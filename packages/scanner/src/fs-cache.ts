import * as fs from "fs";

/*
 * Existence checks memoised for one scan. The Next.js and framework analyzers look for package.json, middleware and layout
 * files by walking up from every file, so the same few paths are asked about thousands of times (over a second on a
 * 2 000-file monorepo). scanPath() clears the memo at the start of each scan, so a later scan sees new files.
 */
const known = new Map<string, boolean>();

export function exists(file: string): boolean {
  let result = known.get(file);
  if (result === undefined) {
    result = fs.existsSync(file);
    known.set(file, result);
  }
  return result;
}

export function clearFsCache(): void {
  known.clear();
}
