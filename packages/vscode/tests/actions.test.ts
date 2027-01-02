import * as fs from "fs";
import * as path from "path";
import { DEFAULT_COMMAND, SCANNED_FILE, SCANNER_VERSION, commentPrefix, ignoreComment } from "../src/report";

describe("editor helpers", () => {
  it("pins the scanner version in the default command, and matches the manifest and the scanner package", () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));
    const scanner = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "..", "scanner", "package.json"), "utf8"));
    expect(DEFAULT_COMMAND).toBe(`npx --yes security-hub@${SCANNER_VERSION}`);
    expect(manifest.contributes.configuration.properties["securityHub.command"].default).toBe(DEFAULT_COMMAND);
    expect(SCANNER_VERSION).toBe(scanner.version);
    expect(DEFAULT_COMMAND).not.toContain("@latest");
  });

  it("rescans on save for every language and config file the scanner reads", () => {
    for (const f of ["a.ts", "b.py", "c.php", "main.go", "App.java", "schema.sql", "ci.yml", "Dockerfile", ".mcp.json", "AGENTS.md", ".cursorrules", "requirements.txt", ".env.local"]) {
      expect([f, SCANNED_FILE.test(f)]).toEqual([f, true]);
    }
    for (const f of ["photo.png", "notes.pdf", "font.woff2"]) expect(SCANNED_FILE.test(f)).toBe(false);
  });

  it("writes the ignore comment in the file's own comment syntax, indented like the line", () => {
    expect(commentPrefix("x.tsx")).toBe("//");
    expect(commentPrefix("app.py")).toBe("#");
    expect(commentPrefix("Dockerfile.prod")).toBe("#");
    expect(commentPrefix("001_init.sql")).toBe("--");
    expect(commentPrefix("README.md")).toBeUndefined();
    expect(ignoreComment("a.ts", "xss", "    res.send(x);")).toBe("    // security-hub-ignore xss -- reviewed: explain why this is safe\n");
    expect(ignoreComment("a.py", "sql-injection", "\tcursor.execute(q)")).toBe("\t# security-hub-ignore sql-injection -- reviewed: explain why this is safe\n");
  });
});
