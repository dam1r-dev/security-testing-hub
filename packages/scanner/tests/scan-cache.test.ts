import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { scanPathCached } from "../src";

jest.setTimeout(60_000);

describe("scanPathCached", () => {
  it("answers an unchanged project from the last result, and scans again after any change", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hub-cache-"));
    const cache = fs.mkdtempSync(path.join(os.tmpdir(), "hub-cache-store-"));
    const file = path.join(dir, "a.js");
    fs.writeFileSync(file, 'app.get("/a", (req, res) => { db.query("SELECT " + req.query.a); });\n');

    const first = scanPathCached(dir, { config: false }, cache);
    expect(first.cached).toBe(false);
    expect(first.summary.findingsCount).toBe(1);

    const second = scanPathCached(dir, { config: false }, cache);
    expect(second.cached).toBe(true);
    expect(second.summary.findingsCount).toBe(1);

    // other options: another entry
    expect(scanPathCached(dir, { config: false, includeTests: true }, cache).cached).toBe(false);

    // a new file anywhere in the project
    fs.writeFileSync(path.join(dir, "b.js"), 'app.get("/b", (req, res) => { res.send(req.query.b); });\n');
    const third = scanPathCached(dir, { config: false }, cache);
    expect(third.cached).toBe(false);
    expect(third.summary.findingsCount).toBe(2);

    // node_modules is not part of the key
    fs.mkdirSync(path.join(dir, "node_modules", "x"), { recursive: true });
    fs.writeFileSync(path.join(dir, "node_modules", "x", "index.js"), "module.exports = 1;\n");
    expect(scanPathCached(dir, { config: false }, cache).cached).toBe(true);

    const entry = fs.readdirSync(cache)[0] as string;
    if (process.platform !== "win32") expect(fs.statSync(path.join(cache, entry)).mode & 0o077).toBe(0);
  });
});
