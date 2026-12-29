import { execFileSync } from "child_process";
import * as fs from "fs";
import * as path from "path";
import * as zlib from "zlib";
import { Finding, ScanResult, Severity } from "security-hub-scanner";

/**
 * `security-hub scan --audit` for everything that is not npm: Go, Python, PHP, Rust, Ruby and Java (Maven / Gradle)
 * dependencies, checked against OSV.dev (the open vulnerability database that also feeds GitHub's advisories).
 * Like `npm audit`, it sends package names and versions (nothing else) and only runs when asked for.
 *
 * Versions come from lock files where the ecosystem has them. Maven has none: the versions written in pom.xml are read,
 * and a Spring Boot jar already built in target/ or build/libs/ gives the exact versions of every library inside it.
 */

export interface Package {
  ecosystem: "Go" | "PyPI" | "Packagist" | "crates.io" | "RubyGems" | "Maven";
  name: string;
  version: string;
  /** Where to point the finding. */
  file: string;
  line: number;
}

export interface OsvVulnerability {
  id: string;
  summary?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
  affected?: Array<{ package?: { name?: string; ecosystem?: string }; ranges?: Array<{ events?: Array<Record<string, string>> }> }>;
}

/** Sends the batch query and the detail lookups; returns `{ results: [{ vulns: [{ id }] }], vulns: { id: OsvVulnerability } }`. */
export type OsvQuery = (queries: Array<{ package: { name: string; ecosystem: string }; version: string }>) => string;

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_DETAILS = 400;

function read(file: string): string | undefined {
  try {
    if (fs.statSync(file).size > MAX_FILE_BYTES) return undefined;
    return fs.readFileSync(file, "utf8");
  } catch {
    return undefined;
  }
}

function lineAt(text: string, index: number): number {
  return index < 0 ? 1 : text.slice(0, index).split("\n").length;
}

// ---- collectors -------------------------------------------------------------

function goMod(dir: string): Package[] {
  const file = path.join(dir, "go.mod");
  const text = read(file);
  if (text === undefined) return [];
  const found: Package[] = [];
  // `go 1.22.1` / `toolchain go1.22.5`: the standard library has advisories of its own
  const toolchain = /^toolchain\s+go(\d+\.\d+(?:\.\d+)?)/m.exec(text) ?? /^go\s+(\d+\.\d+\.\d+)\s*$/m.exec(text);
  if (toolchain) found.push({ ecosystem: "Go", name: "stdlib", version: toolchain[1] as string, file, line: lineAt(text, toolchain.index) });
  let inBlock = false;
  text.split("\n").forEach((raw, i) => {
    const line = raw.replace(/\/\/.*$/, "").trim();
    if (/^require\s*\($/.test(line)) return void (inBlock = true);
    if (inBlock && line === ")") return void (inBlock = false);
    const m = (inBlock ? /^(\S+)\s+(v\S+)$/ : /^require\s+(\S+)\s+(v\S+)$/).exec(line);
    if (m) found.push({ ecosystem: "Go", name: m[1] as string, version: (m[2] as string).replace(/^v/, ""), file, line: i + 1 });
  });
  return found;
}

function requirements(dir: string): Package[] {
  let names: string[];
  try {
    names = fs.readdirSync(dir).filter((n) => /^requirements[\w.-]*\.txt$/i.test(n) && !/dev|test|lint|doc/i.test(n));
  } catch {
    return [];
  }
  const found: Package[] = [];
  for (const name of names) {
    const file = path.join(dir, name);
    (read(file) ?? "").split("\n").forEach((raw, i) => {
      const m = /^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*===?\s*([\w.!+-]+)/.exec(raw.replace(/#.*$/, ""));
      if (m) found.push({ ecosystem: "PyPI", name: m[1] as string, version: m[2] as string, file, line: i + 1 });
    });
  }
  return found;
}

/** `[[package]]` tables with `name = "x"` and `version = "1.2"`: poetry.lock, uv.lock, Cargo.lock. */
function tomlPackages(file: string, ecosystem: Package["ecosystem"]): Package[] {
  const text = read(file);
  if (text === undefined) return [];
  const found: Package[] = [];
  const re = /^\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"/gm;
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    found.push({ ecosystem, name: m[1] as string, version: m[2] as string, file, line: lineAt(text, m.index) });
  }
  return found;
}

function pipfileLock(dir: string): Package[] {
  const file = path.join(dir, "Pipfile.lock");
  const text = read(file);
  if (text === undefined) return [];
  try {
    const parsed = JSON.parse(text) as { default?: Record<string, { version?: string }> };
    return Object.entries(parsed.default ?? {})
      .filter(([, v]) => typeof v.version === "string" && v.version.startsWith("=="))
      .map(([name, v]) => ({ ecosystem: "PyPI" as const, name, version: (v.version as string).slice(2), file, line: lineAt(text, text.indexOf(`"${name}"`)) }));
  } catch {
    return [];
  }
}

function composerLock(dir: string): Package[] {
  const file = path.join(dir, "composer.lock");
  const text = read(file);
  if (text === undefined) return [];
  try {
    const parsed = JSON.parse(text) as { packages?: Array<{ name?: string; version?: string }> };
    return (parsed.packages ?? [])
      .filter((p) => p.name && p.version && /^v?\d/.test(p.version))
      .map((p) => ({ ecosystem: "Packagist" as const, name: p.name as string, version: (p.version as string).replace(/^v/, ""), file, line: lineAt(text, text.indexOf(`"name": "${p.name}"`)) }));
  } catch {
    return [];
  }
}

function gemfileLock(dir: string): Package[] {
  const file = path.join(dir, "Gemfile.lock");
  const text = read(file);
  if (text === undefined) return [];
  const found: Package[] = [];
  text.split("\n").forEach((raw, i) => {
    const m = /^ {4}([\w.-]+) \(([\d][\w.]*)\)$/.exec(raw);
    if (m) found.push({ ecosystem: "RubyGems", name: m[1] as string, version: m[2] as string, file, line: i + 1 });
  });
  return found;
}

function gradleLock(dir: string): Package[] {
  const file = path.join(dir, "gradle.lockfile");
  const text = read(file);
  if (text === undefined) return [];
  const found: Package[] = [];
  text.split("\n").forEach((raw, i) => {
    const m = /^([\w.-]+):([\w.-]+):([\w.-]+)=/.exec(raw);
    if (m) found.push({ ecosystem: "Maven", name: `${m[1]}:${m[2]}`, version: m[3] as string, file, line: i + 1 });
  });
  return found;
}

/** Versions written in pom.xml: the parent (Spring Boot's starter parent is reported as spring-boot) and dependencies with a version. */
function pom(dir: string): { packages: Package[]; managed: number } {
  const file = path.join(dir, "pom.xml");
  const text = read(file);
  if (text === undefined) return { packages: [], managed: 0 };
  const properties = new Map<string, string>();
  const props = /<properties>([\s\S]*?)<\/properties>/.exec(text)?.[1] ?? "";
  for (const m of props.matchAll(/<([\w.-]+)>([^<]+)<\/\1>/g)) properties.set(m[1] as string, (m[2] as string).trim());
  const resolve = (v: string | undefined): string | undefined => {
    const value = v?.trim().replace(/\$\{([\w.-]+)\}/g, (_, key: string) => properties.get(key) ?? `\${${key}}`);
    return value && /^\d[\w.-]*$/.test(value) ? value : undefined;
  };
  const tag = (block: string, name: string): string | undefined => new RegExp(`<${name}>([^<]+)</${name}>`).exec(block)?.[1]?.trim();
  const packages: Package[] = [];
  let managed = 0;
  const parent = /<parent>([\s\S]*?)<\/parent>/.exec(text);
  if (parent) {
    const group = tag(parent[1] as string, "groupId");
    const artifact = tag(parent[1] as string, "artifactId");
    const version = resolve(tag(parent[1] as string, "version"));
    if (group && artifact && version) {
      const name = group === "org.springframework.boot" && artifact === "spring-boot-starter-parent" ? "org.springframework.boot:spring-boot" : `${group}:${artifact}`;
      packages.push({ ecosystem: "Maven", name, version, file, line: lineAt(text, parent.index) });
    }
  }
  const body = text.replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, (m) => " ".repeat(m.length));
  for (const m of body.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const block = m[1] as string;
    if (/<scope>\s*test\s*<\/scope>/.test(block)) continue;
    const group = tag(block, "groupId");
    const artifact = tag(block, "artifactId");
    if (!group || !artifact) continue;
    const version = resolve(tag(block, "version"));
    if (!version) {
      managed += 1;
      continue;
    }
    packages.push({ ecosystem: "Maven", name: `${group}:${artifact}`, version, file, line: lineAt(text, m.index ?? -1) });
  }
  return { packages, managed };
}

// ---- built jars -------------------------------------------------------------

interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  localOffset: number;
}

/** The central directory of a zip file (enough to find entries; ZIP64 archives are not read). */
function zipEntries(buffer: Buffer): ZipEntry[] {
  const min = Math.max(0, buffer.length - 65_557);
  let end = -1;
  for (let i = buffer.length - 22; i >= min; i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      end = i;
      break;
    }
  }
  if (end < 0) return [];
  const count = buffer.readUInt16LE(end + 10);
  let offset = buffer.readUInt32LE(end + 16);
  const entries: ZipEntry[] = [];
  for (let i = 0; i < count && offset + 46 <= buffer.length; i++) {
    if (buffer.readUInt32LE(offset) !== 0x02014b50) break;
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    entries.push({
      name: buffer.toString("utf8", offset + 46, offset + 46 + nameLength),
      method: buffer.readUInt16LE(offset + 10),
      compressedSize: buffer.readUInt32LE(offset + 20),
      localOffset: buffer.readUInt32LE(offset + 42),
    });
    offset += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

function entryData(buffer: Buffer, entry: ZipEntry): Buffer | undefined {
  const local = entry.localOffset;
  if (local + 30 > buffer.length || buffer.readUInt32LE(local) !== 0x04034b50) return undefined;
  const start = local + 30 + buffer.readUInt16LE(local + 26) + buffer.readUInt16LE(local + 28);
  const raw = buffer.subarray(start, start + entry.compressedSize);
  if (entry.method === 0) return raw;
  if (entry.method === 8) {
    try {
      return zlib.inflateRawSync(raw);
    } catch {
      return undefined;
    }
  }
  return undefined;
}

// Libraries built without Maven (Spring Framework, Tomcat, Netty...) carry no pom.properties: their group comes from the file name.
const GROUP_BY_FILE: Array<[RegExp, string]> = [
  [/^tomcat-embed-/, "org.apache.tomcat.embed"],
  [/^spring-security-/, "org.springframework.security"],
  [/^spring-boot/, "org.springframework.boot"],
  [/^spring-data-/, "org.springframework.data"],
  [/^spring-(?:aop|aspects|beans|context|context-support|core|expression|jcl|jdbc|jms|messaging|orm|oxm|r2dbc|test|tx|web|webflux|webmvc|websocket)$/, "org.springframework"],
  [/^micrometer-/, "io.micrometer"],
  [/^netty-/, "io.netty"],
  [/^reactor-(?:core|netty)/, "io.projectreactor"],
  [/^hibernate-core$/, "org.hibernate.orm"],
  [/^h2$/, "com.h2database"],
  [/^undertow-/, "io.undertow"],
  [/^jetty-/, "org.eclipse.jetty"],
];

function libraryFromFileName(entryName: string): { name: string; version: string } | undefined {
  const m = /([^/]+?)-(\d[\w.]*?)(?:\.RELEASE|\.Final)?\.jar$/.exec(entryName);
  if (!m) return undefined;
  const group = GROUP_BY_FILE.find(([re]) => re.test(m[1] as string))?.[1];
  return group ? { name: `${group}:${m[1]}`, version: m[2] as string } : undefined;
}

/** Libraries inside a Spring Boot jar / war (BOOT-INF/lib, WEB-INF/lib), from each library's own pom.properties or its file name. */
export function jarLibraries(jarFile: string): Array<{ name: string; version: string }> {
  let buffer: Buffer;
  try {
    if (fs.statSync(jarFile).size > 512 * 1024 * 1024) return [];
    buffer = fs.readFileSync(jarFile);
  } catch {
    return [];
  }
  const found: Array<{ name: string; version: string }> = [];
  for (const entry of zipEntries(buffer)) {
    if (!/^(?:BOOT-INF|WEB-INF)\/lib\/[^/]+\.jar$/.test(entry.name)) continue;
    const nested = entryData(buffer, entry);
    if (!nested) continue;
    const before = found.length;
    for (const inner of zipEntries(nested)) {
      if (!/^META-INF\/maven\/[^/]+\/[^/]+\/pom\.properties$/.test(inner.name)) continue;
      const text = entryData(nested, inner)?.toString("utf8") ?? "";
      const group = /^groupId=(.+)$/m.exec(text)?.[1]?.trim();
      const artifact = /^artifactId=(.+)$/m.exec(text)?.[1]?.trim();
      const version = /^version=(.+)$/m.exec(text)?.[1]?.trim();
      if (group && artifact && version) found.push({ name: `${group}:${artifact}`, version });
    }
    if (found.length === before) {
      const fromName = libraryFromFileName(entry.name);
      if (fromName) found.push(fromName);
    }
  }
  return found;
}

function builtJars(dir: string): string[] {
  const jars: string[] = [];
  for (const folder of ["target", path.join("build", "libs")]) {
    try {
      for (const name of fs.readdirSync(path.join(dir, folder))) {
        if (/\.(?:jar|war)$/.test(name) && !/-(?:sources|javadoc|plain|tests)\.jar$/.test(name)) jars.push(path.join(dir, folder, name));
      }
    } catch {
      // no build output
    }
  }
  return jars;
}

const MANIFESTS = new Set([
  "package.json", "go.mod", "poetry.lock", "uv.lock", "Pipfile.lock", "composer.lock", "Cargo.lock", "Gemfile.lock", "gradle.lockfile", "pom.xml",
  "pyproject.toml", "build.gradle", "build.gradle.kts",
]);
const SKIP_DIRS = new Set(["node_modules", "vendor", "target", "build", "dist", "out", ".git", ".venv", "venv", "env", "__pycache__", ".next", ".gradle", "site-packages"]);

/**
 * The folders under `root` (itself included, at most 3 levels down) that hold a dependency list: in a monorepo or a
 * backend/ + frontend/ project the manifests are not in the root.
 */
export function dependencyDirs(root: string, maxDepth = 3): string[] {
  const found: string[] = [];
  const walk = (dir: string, depth: number): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    if (entries.some((e) => e.isFile() && (MANIFESTS.has(e.name) || /^requirements[\w.-]*\.txt$/i.test(e.name)))) found.push(dir);
    if (depth >= maxDepth) return;
    for (const e of entries) if (e.isDirectory() && !SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) walk(path.join(dir, e.name), depth + 1);
  };
  walk(root, 0);
  return found;
}

/** requirements*.txt lines that name a package without an exact version: what pip installs there is not known. */
function unpinnedRequirements(dir: string): number {
  let count = 0;
  try {
    for (const name of fs.readdirSync(dir).filter((n) => /^requirements[\w.-]*\.txt$/i.test(n) && !/dev|test|lint|doc/i.test(n))) {
      for (const raw of (read(path.join(dir, name)) ?? "").split("\n")) {
        const line = raw.replace(/#.*$/, "").trim();
        if (/^[A-Za-z0-9][\w.-]*(?:\[[^\]]*\])?(?:\s*(?:[<>!~]=?|>)[^=]*)?$/.test(line) && !/===?/.test(line)) count += 1;
      }
    }
  } catch {
    // no folder
  }
  return count;
}

/** Every pinned dependency in `root` and the folders below it that hold one, and notes about what could not be read. */
export function collectPackages(root: string): { packages: Package[]; notes: string[] } {
  const packages: Package[] = [];
  const notes: string[] = [];
  for (const dir of dependencyDirs(root)) {
    const part = collectIn(dir);
    packages.push(...part.packages);
    const where = path.relative(root, dir).split(path.sep).join("/");
    notes.push(...part.notes.map((n) => (where ? n.replace(/^--audit: /, `--audit (${where}): `) : n)));
  }
  return { packages, notes };
}

function collectIn(dir: string): { packages: Package[]; notes: string[] } {
  const notes: string[] = [];
  const unpinned = unpinnedRequirements(dir);
  if (unpinned > 0) {
    notes.push(
      `--audit: requirements.txt lists ${unpinned} package(s) without an exact version (==), so which version gets installed is not known and they are not checked. ` +
        "Pin them (pip freeze > requirements.txt) or use a lock file (poetry.lock, uv.lock).",
    );
  }
  if (fs.existsSync(path.join(dir, "pyproject.toml")) && !["poetry.lock", "uv.lock", "Pipfile.lock"].some((l) => fs.existsSync(path.join(dir, l))) && !fs.readdirSync(dir).some((n) => /^requirements/i.test(n))) {
    notes.push("--audit: pyproject.toml has no lock file next to it (poetry.lock, uv.lock), so the installed versions are not known and are not checked.");
  }
  const packages = [
    ...goMod(dir),
    ...requirements(dir),
    ...tomlPackages(path.join(dir, "poetry.lock"), "PyPI"),
    ...tomlPackages(path.join(dir, "uv.lock"), "PyPI"),
    ...pipfileLock(dir),
    ...composerLock(dir),
    ...tomlPackages(path.join(dir, "Cargo.lock"), "crates.io"),
    ...gemfileLock(dir),
    ...gradleLock(dir),
  ];
  const fromPom = pom(dir);
  const manifest = fs.existsSync(path.join(dir, "pom.xml")) ? path.join(dir, "pom.xml") : path.join(dir, "build.gradle");
  const manifestText = read(manifest) ?? "";
  const jars = builtJars(dir);
  const fromJars = new Map<string, Package>();
  for (const jar of jars) {
    for (const lib of jarLibraries(jar)) {
      const artifact = lib.name.split(":")[1] ?? lib.name;
      const index = manifestText.indexOf(`<artifactId>${artifact}</artifactId>`);
      fromJars.set(lib.name, { ecosystem: "Maven", name: lib.name, version: lib.version, file: manifest, line: lineAt(manifestText, index) });
    }
  }
  if (fromJars.size > 0) {
    packages.push(...fromJars.values());
    // pom entries the jar already resolved are not asked twice (the parent stays: it is not a library in the jar)
    packages.push(...fromPom.packages.filter((p) => !fromJars.has(p.name)));
    const newestJar = Math.max(...jars.map((j) => fs.statSync(j).mtimeMs));
    if (fs.existsSync(manifest) && fs.statSync(manifest).mtimeMs > newestJar) {
      notes.push(`--audit: the jar in ${path.relative(dir, path.dirname(jars[0] as string)) || "."} is older than ${path.basename(manifest)}; rebuild it so the versions checked are the ones you ship.`);
    }
  } else {
    packages.push(...fromPom.packages);
    if (fromPom.managed > 0) {
      notes.push(
        `--audit: ${fromPom.managed} Maven dependencies take their version from the parent or a BOM, and their own dependencies (Tomcat, Jackson...) are not listed in pom.xml. ` +
          "Build the jar first (mvn package) and scan again: the versions inside it are checked too.",
      );
    }
  }
  return { packages, notes };
}

// ---- OSV query --------------------------------------------------------------

// Runs in a child node process so the scan itself stays synchronous. Reads the queries on stdin, prints one JSON object.
const FETCH_SCRIPT = `
const chunks = [];
process.stdin.on("data", (c) => chunks.push(c)).on("end", async () => {
  const queries = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  const post = async (url, body) => {
    const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!res.ok) throw new Error("OSV answered " + res.status);
    return res.json();
  };
  try {
    const results = [];
    for (let i = 0; i < queries.length; i += 1000) results.push(...(await post("https://api.osv.dev/v1/querybatch", { queries: queries.slice(i, i + 1000) })).results);
    const ids = [...new Set(results.flatMap((r) => (r.vulns || []).map((v) => v.id)))].slice(0, ${MAX_DETAILS});
    const vulns = {};
    for (let i = 0; i < ids.length; i += 8) {
      await Promise.all(ids.slice(i, i + 8).map(async (id) => {
        const res = await fetch("https://api.osv.dev/v1/vulns/" + encodeURIComponent(id));
        if (res.ok) vulns[id] = await res.json();
      }));
    }
    process.stdout.write(JSON.stringify({ results, vulns }));
  } catch (e) {
    process.stdout.write(JSON.stringify({ error: String(e && e.message || e) }));
  }
});
`;

const defaultQuery: OsvQuery = (queries) =>
  execFileSync(process.execPath, ["-e", FETCH_SCRIPT], { input: JSON.stringify(queries), timeout: 180_000, maxBuffer: 128 * 1024 * 1024 }).toString();

// ---- findings ---------------------------------------------------------------

const SEVERITY: Record<string, Severity> = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };
const RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

/** Rough version order that works for the usual dotted versions (1.2.10 > 1.2.9); qualifiers sort before the release. */
export function compareVersions(a: string, b: string): number {
  const parts = (v: string) => v.split(/[.+-]/).map((p) => (/^\d+$/.test(p) ? Number(p) : p));
  const x = parts(a);
  const y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i];
    const q = y[i];
    if (p === undefined) return typeof q === "number" ? -1 : 1;
    if (q === undefined) return typeof p === "number" ? 1 : -1;
    if (p === q) continue;
    if (typeof p === "number" && typeof q === "number") return p - q;
    if (typeof p === "number") return 1;
    if (typeof q === "number") return -1;
    return p < q ? -1 : 1;
  }
  return 0;
}

/** The lowest fixed version above the installed one, for this package. */
function fixedVersion(vuln: OsvVulnerability, pkg: Package): string | undefined {
  const fixes: string[] = [];
  for (const affected of vuln.affected ?? []) {
    if ((affected.package?.name ?? "").toLowerCase() !== pkg.name.toLowerCase()) continue;
    for (const range of affected.ranges ?? []) for (const event of range.events ?? []) if (event.fixed) fixes.push(event.fixed.replace(/^v/, ""));
  }
  return fixes.filter((f) => compareVersions(f, pkg.version) > 0).sort(compareVersions)[0];
}

function severityOf(vuln: OsvVulnerability): Severity {
  return SEVERITY[(vuln.database_specific?.severity ?? "").toUpperCase()] ?? "medium";
}

export function osvFindings(packages: Package[], report: string): { findings: Finding[]; error?: string } {
  let parsed: { results?: Array<{ vulns?: Array<{ id: string }> }>; vulns?: Record<string, OsvVulnerability>; error?: string };
  try {
    parsed = JSON.parse(report);
  } catch {
    return { findings: [], error: "OSV.dev did not return a report" };
  }
  if (parsed.error) return { findings: [], error: parsed.error };
  const findings: Finding[] = [];
  packages.forEach((pkg, index) => {
    const ids = (parsed.results?.[index]?.vulns ?? []).map((v) => v.id);
    // the same problem is often listed under several ids (GHSA-..., CVE-..., GO-...): count it once
    const seen = new Set<string>();
    const vulns: OsvVulnerability[] = [];
    for (const id of ids) {
      if (seen.has(id)) continue;
      const vuln = parsed.vulns?.[id] ?? { id };
      seen.add(id);
      for (const alias of vuln.aliases ?? []) seen.add(alias);
      vulns.push(vuln);
    }
    if (vulns.length === 0) return;
    const ranked = vulns.map((v) => ({ v, severity: severityOf(v) })).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
    const worst = ranked[0]?.severity ?? "medium";
    const counts = (["critical", "high"] as Severity[]).map((s) => [s, ranked.filter((r) => r.severity === s).length] as const).filter(([, n]) => n > 0);
    const fixes = vulns.map((v) => fixedVersion(v, pkg)).filter((f): f is string => !!f).sort(compareVersions);
    const fix = fixes[fixes.length - 1];
    const label = pkg.name === "stdlib" ? `Go ${pkg.version} (standard library)` : `${pkg.name}@${pkg.version}`;
    const top = ranked.slice(0, 3).map((r) => r.v.summary ?? r.v.id);
    findings.push({
      ruleId: "vulnerable-dependency",
      severity: worst,
      confidence: "high",
      message:
        `${label} has ${vulns.length > 1 ? `${vulns.length} known vulnerabilities` : "a known vulnerability"}` +
        `${counts.length > 0 ? ` (${counts.map(([s, n]) => `${n} ${s}`).join(", ")})` : ""}: ${top.join("; ")} ` +
        `(https://osv.dev/vulnerability/${ranked[0]?.v.id}). ` +
        (fix ? `${vulns.length > 1 ? `The lowest version that fixes all of them is ${fix}` : `Upgrade to ${fix} or later`}${pkg.ecosystem === "Maven" && pkg.file.endsWith("pom.xml") ? " (for a library managed by Spring Boot: upgrade the Spring Boot parent, or set its version property)" : ""}.` : "No fixed version is published yet: check the advisory for a workaround."),
      location: { file: pkg.file, startLine: pkg.line, startColumn: 1, endLine: pkg.line, endColumn: 1 },
      sourceSnippet: label,
      sinkSnippet: top[0] ?? "known vulnerability",
    });
  });
  return { findings };
}

/** Checks the non-npm dependencies of `dir` against OSV.dev. Nothing is sent when no pinned dependency is found. */
export function osvResults(dir: string, query: OsvQuery = defaultQuery): { results: ScanResult[]; warnings: string[]; checked: number } {
  const { packages, notes } = collectPackages(dir);
  const checked = packages.length;
  if (checked === 0) return { results: [], warnings: notes, checked };
  let report: string;
  try {
    report = query(packages.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })));
  } catch (error) {
    return { results: [], checked, warnings: [...notes, `--audit: could not reach OSV.dev (${(error as Error).message.split("\n")[0]}). Are you online?`] };
  }
  const { findings, error } = osvFindings(packages, report);
  if (error) return { results: [], checked, warnings: [...notes, `--audit: ${error}`] };
  const byFile = new Map<string, Finding[]>();
  for (const finding of findings) byFile.set(finding.location.file, [...(byFile.get(finding.location.file) ?? []), finding]);
  return { results: [...byFile].map(([file, list]) => ({ file, findings: list })), warnings: notes, checked };
}
