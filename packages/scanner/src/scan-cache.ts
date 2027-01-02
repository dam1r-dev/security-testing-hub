import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ScanOptions, ScanSummary, scanPath } from "./index";

/*
 * A scan of an unchanged project, answered from the last result. The whole project is scanned as one (a flow may cross files), so the
 * cache is all or nothing: the key covers every file under the folder (path, size, modification time) except dependency and VCS
 * folders, the lock files, the options and the scanner's own version. Any change anywhere scans again. Used by the agent hook and the
 * MCP server, which ask about the same project after every turn.
 *
 * The entry holds findings (snippets of the code, secrets already redacted): it is written to the user's temp folder, readable by
 * the user only.
 */

const SKIP = new Set(["node_modules", ".git", ".hg", ".svn", ".next", ".nuxt", ".turbo", ".cache", "dist", "build", "out", "coverage", "__pycache__", ".venv", "venv", "target", "vendor"]);
const MAX_FILES = 50_000;

// eslint-disable-next-line @typescript-eslint/no-require-imports
const VERSION: string = (require("../package.json") as { version: string }).version;

function fingerprint(root: string, options: ScanOptions): string | undefined {
  const hash = crypto.createHash("sha256");
  hash.update(`${VERSION}\n${JSON.stringify({ ignore: options.ignore ?? [], includeTests: !!options.includeTests, config: options.config ?? null })}\n`);
  const stack = [root];
  let files = 0;
  while (stack.length > 0) {
    const dir = stack.pop() as string;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP.has(entry.name)) stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      if (++files > MAX_FILES) return undefined; // too big to fingerprint cheaply: just scan
      try {
        const stat = fs.statSync(full);
        hash.update(`${path.relative(root, full)}\0${stat.size}\0${stat.mtimeMs}\n`);
      } catch {
        hash.update(`${path.relative(root, full)}\0gone\n`);
      }
    }
  }
  return hash.digest("hex");
}

function cacheFile(root: string, dir?: string): string {
  const base = dir ?? path.join(os.tmpdir(), "security-hub-cache");
  return path.join(base, `${crypto.createHash("sha256").update(path.resolve(root)).digest("hex").slice(0, 32)}.json`);
}

export interface CachedScan {
  summary: ScanSummary;
  /** true: answered from the cache, nothing was scanned */
  cached: boolean;
}

/** `scanPath`, but an unchanged project gets the last result back. `cacheDir` is for tests. */
export function scanPathCached(targetPath: string, options: ScanOptions = {}, cacheDir?: string): CachedScan {
  const root = path.resolve(targetPath);
  let key: string | undefined;
  try {
    key = fs.statSync(root).isDirectory() && !options.analyzers ? fingerprint(root, options) : undefined;
  } catch {
    key = undefined;
  }
  const file = cacheFile(root, cacheDir);
  if (key) {
    try {
      const entry = JSON.parse(fs.readFileSync(file, "utf8")) as { key: string; summary: ScanSummary };
      if (entry.key === key && entry.summary && Array.isArray(entry.summary.results)) return { summary: entry.summary, cached: true };
    } catch {
      // no entry yet, or an unreadable one: scan
    }
  }
  const summary = scanPath(targetPath, options);
  if (key) {
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      fs.writeFileSync(file, JSON.stringify({ key, summary }), { mode: 0o600 });
    } catch {
      // a read-only temp folder only costs the next scan its speed
    }
  }
  return { summary, cached: false };
}
