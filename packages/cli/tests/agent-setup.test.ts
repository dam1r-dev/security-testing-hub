import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { AGENT_INSTRUCTIONS, HOOK_COMMAND, planAgentSetup, runAgentSetup } from "../src/commands/agent-setup";

function project(files: Record<string, string> = {}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hub-agent-"));
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

const read = (dir: string, name: string): string => fs.readFileSync(path.join(dir, name), "utf8");

describe("agent-setup", () => {
  let log: jest.SpyInstance;
  beforeEach(() => {
    log = jest.spyOn(console, "log").mockImplementation(() => undefined);
  });
  afterEach(() => log.mockRestore());

  it("shows the plan and writes nothing without --write", () => {
    const dir = project();
    expect(runAgentSetup(dir)).toBe(0);
    expect(fs.readdirSync(dir)).toEqual([]);
    expect(planAgentSetup(dir).map((f) => [path.relative(dir, f.file).split(path.sep).join("/"), f.action])).toEqual([
      [".mcp.json", "create"],
      [".cursor/mcp.json", "create"],
      [".cursor/rules/security-hub.mdc", "create"],
      [".vscode/mcp.json", "create"],
      ["AGENTS.md", "create"],
      [".claude/settings.json", "create"],
    ]);
  });

  it("merges into existing files, pins the version, and is idempotent", () => {
    const dir = project({
      ".mcp.json": JSON.stringify({ mcpServers: { db: { command: "docker", args: ["run", "db-mcp"] } } }),
      ".vscode/mcp.json": '{\n  // team servers\n  "servers": { "docs": { "type": "http", "url": "https://docs.example.com/mcp" } },\n}\n',
      "AGENTS.md": "# Rules\n\nUse pnpm.\n",
      ".claude/settings.json": JSON.stringify({ permissions: { allow: ["Bash(npm test:*)"] }, hooks: { Stop: [{ hooks: [{ type: "command", command: "echo bye" }] }] } }),
    });
    expect(runAgentSetup(dir, { write: true })).toBe(0);
    const mcp = JSON.parse(read(dir, ".mcp.json"));
    expect(Object.keys(mcp.mcpServers)).toEqual(["db", "security-hub"]);
    expect(mcp.mcpServers["security-hub"].args[1]).toMatch(/^security-hub@\d+\.\d+\.\d+$/);
    expect(Object.keys(JSON.parse(read(dir, ".vscode/mcp.json")).servers)).toEqual(["docs", "security-hub"]);
    expect(read(dir, "AGENTS.md")).toContain("Use pnpm.");
    expect(read(dir, "AGENTS.md")).toContain(AGENT_INSTRUCTIONS);
    const settings = JSON.parse(read(dir, ".claude/settings.json"));
    expect(settings.permissions.allow).toEqual(["Bash(npm test:*)"]);
    expect(settings.hooks.Stop).toHaveLength(2);
    expect(settings.hooks.Stop[1].hooks[0].command).toBe(HOOK_COMMAND);
    // a second run changes nothing and adds no duplicates
    expect(planAgentSetup(dir).every((f) => f.action === "unchanged")).toBe(true);
  });

  it("updates its own AGENTS.md section in place and leaves unreadable JSON alone", () => {
    const dir = project({ "AGENTS.md": "# Rules\n\n<!-- security-hub:start -->\nold text\n<!-- security-hub:end -->\n\nMore rules.\n", ".mcp.json": "{ not json" });
    runAgentSetup(dir, { write: true });
    const text = read(dir, "AGENTS.md");
    expect(text).not.toContain("old text");
    expect(text.indexOf("More rules.")).toBeGreaterThan(text.indexOf("security-hub:end"));
    expect(read(dir, ".mcp.json")).toBe("{ not json");
  });

  it("limits the work to --only targets and rejects unknown ones", () => {
    const dir = project();
    const error = jest.spyOn(console, "error").mockImplementation(() => undefined);
    expect(runAgentSetup(dir, { only: ["emacs"] })).toBe(2);
    error.mockRestore();
    runAgentSetup(dir, { write: true, only: ["claude"] });
    expect(fs.readdirSync(dir)).toEqual([".mcp.json"]);
  });
});
