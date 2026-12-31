import * as fs from "fs";
import * as path from "path";
import { FileCache } from "../file-cache";
import { applyInlineSuppressions } from "../suppress";
import { Finding, ScanResult } from "../types";
import { analyzeFirebaseRules, analyzeRealtimeDatabaseRules } from "./firebase-rules";
import { SqlFile, analyzeSupabaseSql } from "./supabase-sql";
import { SPRING_CONFIG_FILE, analyzeSpringConfig } from "./java-config";
import { envFallbackFindings } from "../secrets/fallback";
import { DOCKERFILE, LOCAL_DOCKERFILE, WORKFLOW_FILE, analyzeDockerfile, analyzeWorkflow } from "./ci";
import { scanAgentConfigs } from "./agent-config";

/**
 * Finds and checks the files that are not source code but decide who can read your data:
 * Supabase SQL migrations, Firestore / Cloud Storage rules, Realtime Database rules.
 */

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const SUPABASE_SQL_MARKER = /\bauth\.(uid|jwt|role)\s*\(|\bto\s+(anon|authenticated)\b|storage\.(buckets|objects)|supabase_functions/i;

const supabaseDependencyCache = new FileCache<boolean>();

function packageHasSupabase(dir: string): boolean | undefined {
  const file = path.join(dir, "package.json");
  const cached = supabaseDependencyCache.get(file);
  if (cached !== undefined) return cached;
  if (!fs.existsSync(file)) return undefined;
  let result = false;
  try {
    const pkg = JSON.parse(fs.readFileSync(file, "utf8"));
    result = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies }).some((d) => d === "supabase" || d.startsWith("@supabase/"));
  } catch {
    result = false;
  }
  supabaseDependencyCache.set(file, result);
  return result;
}

/** Does a package.json between `file` and `root` (inclusive) depend on Supabase? */
function projectUsesSupabase(file: string, root: string): boolean {
  let dir = path.dirname(file);
  for (let depth = 0; depth < 12; depth++) {
    if (packageHasSupabase(dir)) return true;
    if (dir === root) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return false;
}

/** The nearest ancestor folder called `supabase` (the Supabase CLI project root), or `root`. */
function supabaseRootOf(file: string, root: string): string {
  let dir = path.dirname(file);
  while (dir.length >= root.length) {
    if (path.basename(dir) === "supabase") return dir;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return root;
}

/** `[api] schemas = ["public", "graphql_public"]` from supabase/config.toml. */
function exposedSchemas(supabaseRoot: string): string[] | undefined {
  try {
    const toml = fs.readFileSync(path.join(supabaseRoot, "config.toml"), "utf8");
    const api = /^\[api\][\s\S]*?(?=^\[|$(?![\s\S]))/m.exec(toml)?.[0] ?? "";
    const list = /^\s*schemas\s*=\s*\[([^\]]*)\]/m.exec(api)?.[1];
    return list ? [...list.matchAll(/["']([^"']+)["']/g)].map((m) => m[1] as string) : undefined;
  } catch {
    return undefined;
  }
}

interface Candidates {
  sql: string[];
  rules: string[];
  rtdb: string[];
  /** Spring Boot settings files. */
  spring: string[];
  /** docker-compose files that may run the app (not the local-development variants). */
  compose: string[];
  /** Dockerfiles that build the shipped image (not Dockerfile.dev and friends). */
  docker: string[];
  /** Application source files, to see whether the app ships the Supabase anon key to browsers. */
  source: string[];
}

const MAX_SOURCE_FILES = 1500;
const COMPOSE_FILE = /^(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml$/i;
// docker-compose.dev.yml, compose.override.yaml, docker-compose.test.yml: made for one developer's machine or CI
const LOCAL_COMPOSE_FILE = /[.-](?:dev|development|local|test|testing|ci|e2e|override)[.-]/i;
const BROWSER_SUPABASE = /(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_SUPABASE|createBrowserClient|import\.meta\.env\.\w*SUPABASE|anon[_-]?key|["']use client["']/i;

/**
 * Does the app put the Supabase anon key into the browser? `undefined` when no Supabase client code was seen at
 * all (then nothing is assumed). Server-only apps that talk to Supabase with the service-role key never publish
 * the anon key, so a missing RLS policy is a safety-net gap there rather than an open door.
 */
function anonKeyShipped(sources: string[]): boolean | undefined {
  let client = false;
  for (const file of sources) {
    const text = read(file);
    if (text === undefined || !/@supabase\/(?:supabase-js|ssr)/.test(text)) continue;
    client = true;
    if (BROWSER_SUPABASE.test(text)) return true;
  }
  return client ? false : undefined;
}

function collect(root: string, skipDirs: Set<string>, isIgnored: (relative: string) => boolean): Candidates {
  const found: Candidates = { sql: [], rules: [], rtdb: [], spring: [], compose: [], docker: [], source: [] };
  const stack = [root];
  while (stack.length > 0) {
    const current = stack.pop() as string;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (isIgnored(path.relative(root, full).split(path.sep).join("/"))) continue;
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name) && !entry.name.startsWith(".")) stack.push(full);
      } else if (entry.isFile()) {
        if (/\.sql$/i.test(entry.name)) found.sql.push(full);
        else if (SPRING_CONFIG_FILE.test(entry.name)) found.spring.push(full);
        else if (COMPOSE_FILE.test(entry.name) && !LOCAL_COMPOSE_FILE.test(entry.name)) found.compose.push(full);
        else if (DOCKERFILE.test(entry.name) && !LOCAL_DOCKERFILE.test(entry.name)) found.docker.push(full);
        else if (/\.rules$/i.test(entry.name)) found.rules.push(full);
        else if (/\.rules\.json$/i.test(entry.name) || entry.name === "database.rules.json") found.rtdb.push(full);
        else if (/\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(entry.name) && found.source.length < MAX_SOURCE_FILES) found.source.push(full);
      }
    }
  }
  return found;
}

function read(file: string): string | undefined {
  try {
    if (fs.statSync(file).size > MAX_FILE_BYTES) return undefined;
    return fs.readFileSync(file, "utf8");
  } catch {
    return undefined;
  }
}

export function scanBackendConfigs(root: string, skipDirs: Set<string>, isIgnored: (relative: string) => boolean): ScanResult[] {
  const candidates = collect(root, skipDirs, isIgnored);
  const results: ScanResult[] = [];
  const texts = new Map<string, string>();
  const findingsByFile = new Map<string, Finding[]>();
  const addFindings = (file: string, findings: Finding[]): void => {
    if (findings.length > 0) findingsByFile.set(file, [...(findingsByFile.get(file) ?? []), ...findings]);
  };

  // Supabase: SQL files grouped by Supabase project, analysed as one migration timeline each.
  const groups = new Map<string, SqlFile[]>();
  for (const file of candidates.sql) {
    const text = read(file);
    if (text === undefined) continue;
    const underSupabase = file.split(path.sep).includes("supabase");
    if (!underSupabase && !projectUsesSupabase(file, root) && !SUPABASE_SQL_MARKER.test(text)) continue;
    texts.set(file, text);
    const key = supabaseRootOf(file, root);
    groups.set(key, [...(groups.get(key) ?? []), { file, text }]);
  }
  for (const [supabaseRoot, files] of groups) {
    const shipped = anonKeyShipped(candidates.source);
    for (const [file, findings] of analyzeSupabaseSql(files, { exposedSchemas: exposedSchemas(supabaseRoot), anonKeyShipped: shipped })) addFindings(file, findings);
  }

  // Firebase: Firestore / Storage rules and Realtime Database rules.
  for (const file of candidates.rules) {
    const text = read(file);
    if (text === undefined) continue;
    const kind = /service\s+firebase\.storage/.test(text) ? "storage" : /service\s+cloud\.firestore/.test(text) ? "firestore" : undefined;
    if (!kind) continue;
    texts.set(file, text);
    addFindings(file, analyzeFirebaseRules(text, file, kind));
  }
  for (const file of candidates.rtdb) {
    const text = read(file);
    if (text === undefined) continue;
    texts.set(file, text);
    addFindings(file, analyzeRealtimeDatabaseRules(text, file));
  }

  // Spring Boot settings: listed only when something in them is reported.
  for (const file of candidates.spring) {
    const text = read(file);
    if (text === undefined) continue;
    const findings = analyzeSpringConfig(text, file);
    if (findings.length === 0) continue;
    texts.set(file, text);
    addFindings(file, findings);
  }

  // docker-compose: `JWT_SECRET: ${JWT_SECRET:-demo}` runs with the demo value wherever the variable is not set.
  for (const file of candidates.compose) {
    const text = read(file);
    if (text === undefined) continue;
    const findings = envFallbackFindings(text, file, "compose");
    if (findings.length === 0) continue;
    texts.set(file, text);
    addFindings(file, findings);
  }

  // Dockerfiles: who the app runs as, which base image, secrets baked into layers.
  for (const file of candidates.docker) {
    const text = read(file);
    if (text === undefined) continue;
    const findings = analyzeDockerfile(text, file);
    if (findings.length === 0) continue;
    texts.set(file, text);
    addFindings(file, findings);
  }

  // GitHub Actions workflows (.github is a hidden folder the walk above skips): only the scanned project's own.
  const workflows = path.join(root, ".github", "workflows");
  let workflowNames: string[] = [];
  try {
    workflowNames = fs.readdirSync(workflows).filter((name) => WORKFLOW_FILE.test(name));
  } catch {
    // no workflows
  }
  for (const name of workflowNames) {
    const file = path.join(workflows, name);
    if (isIgnored(path.relative(root, file).split(path.sep).join("/"))) continue;
    const text = read(file);
    if (text === undefined) continue;
    const findings = analyzeWorkflow(text, file);
    if (findings.length === 0) continue;
    texts.set(file, text);
    addFindings(file, findings);
  }

  // AI coding agents: instruction files, MCP server lists and agent settings (hidden folders the walk skips).
  for (const [file, { text, findings }] of scanAgentConfigs(root, isIgnored)) {
    texts.set(file, text);
    addFindings(file, findings);
  }

  for (const file of [...texts.keys()].sort()) {
    const { kept, suppressed } = applyInlineSuppressions(findingsByFile.get(file) ?? [], texts.get(file) ?? "");
    const result: ScanResult = { file, findings: kept };
    if (suppressed > 0) result.suppressed = suppressed;
    results.push(result);
  }
  return results;
}
