import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { directDependencies, editDistance, lookalikeOf, suspiciousDependencyResults } from "../src/commands/slopsquat";

function project(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hub-slop-"));
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

describe("suspicious dependencies", () => {
  it("measures one-letter differences, swaps included", () => {
    expect(editDistance("expresss", "express")).toBe(1);
    expect(editDistance("reqeusts", "requests")).toBe(1);
    expect(editDistance("lodash", "lodash")).toBe(0);
    expect(lookalikeOf("expresss", "npm")).toBe("express");
    expect(lookalikeOf("reqeusts", "PyPI")).toBe("requests");
    expect(lookalikeOf("preact", "npm")).toBeUndefined(); // both real
    expect(lookalikeOf("express-session", "npm")).toBeUndefined();
    expect(lookalikeOf("Flask_Cors", "PyPI")).toBeUndefined(); // flask-cors, normalized
  });

  it("reads direct dependencies, skipping workspaces, local paths, private scopes and private indexes", () => {
    const dir = project({
      "package.json": JSON.stringify({ name: "app", dependencies: { react: "19.0.0", "@acme/ui": "1.0.0", shared: "workspace:*", local: "file:../x" }, devDependencies: { vitest: "3.0.0" } }, null, 2),
      ".npmrc": "@acme:registry=https://npm.acme.dev/\n",
      "backend/requirements.txt": "fastapi==0.110.0\nuvicorn[standard]>=0.29\n-e .\n",
      "ml/requirements.txt": "--extra-index-url https://pypi.acme.dev/simple\nacme-models==1.0\n",
    });
    expect(directDependencies(dir).map((d) => `${d.ecosystem}:${d.name}`).sort()).toEqual(["PyPI:fastapi", "PyPI:uvicorn", "npm:react", "npm:vitest"]);
  });

  it("reports names the registry does not know, look-alikes and barely used packages", () => {
    const dir = project({
      "package.json": JSON.stringify({ dependencies: { react: "19.0.0", "react-auth-helper-pro": "1.0.0", expresss: "4.0.0", "tiny-lib": "1.0.0" } }, null, 2),
    });
    const lookup = (deps: Array<{ ecosystem: "npm" | "PyPI"; name: string }>) =>
      deps.map((d) => ({ ...d, exists: d.name !== "react-auth-helper-pro", weeklyDownloads: d.name === "tiny-lib" ? 3 : d.name === "expresss" ? 900 : 1_000_000 }));
    const { results } = suspiciousDependencyResults(dir, lookup);
    const found = results.flatMap((r) => r.findings.map((f) => `${f.severity}:${f.sourceSnippet}`)).sort();
    expect(found).toEqual(["high:expresss", "high:react-auth-helper-pro", "low:tiny-lib"]);
  });

  it("does not call an established package a look-alike (thousands of weekly downloads)", () => {
    const dir = project({ "package.json": JSON.stringify({ dependencies: { "react-dnd": "16.0.0", expresss: "1.0.0" } }) });
    const lookup = (deps: Array<{ ecosystem: "npm" | "PyPI"; name: string }>) => deps.map((d) => ({ ...d, exists: true, weeklyDownloads: d.name === "expresss" ? 12 : 2_000_000 }));
    expect(suspiciousDependencyResults(dir, lookup).results.flatMap((r) => r.findings.map((f) => f.sourceSnippet))).toEqual(["expresss", "expresss"]);
  });

  it("warns instead of failing when the registries cannot be reached", () => {
    const dir = project({ "package.json": JSON.stringify({ dependencies: { react: "19.0.0" } }) });
    const { results, warnings } = suspiciousDependencyResults(dir, () => {
      throw new Error("offline");
    });
    expect(results).toEqual([]);
    expect(warnings[0]).toContain("offline");
  });
});
