# Using Security Testing Hub from an AI coding agent

Most vibe-coded projects are written by an agent (Claude Code, Cursor, VS Code Copilot, Windsurf, Cline, Codex). The scanner
works best **inside** that loop: the agent writes code, scans it, fixes what is found and scans again, before you ever see
the change.

## One command

```bash
npx security-hub agent-setup          # shows what it would add
npx security-hub agent-setup --write  # writes it
```

| File | For | What it adds |
|---|---|---|
| `.mcp.json` | Claude Code | the `security-hub` MCP server |
| `.cursor/mcp.json`, `.cursor/rules/security-hub.mdc` | Cursor | the MCP server and an always-on rule |
| `.vscode/mcp.json` | VS Code (Copilot agent mode) | the MCP server |
| `AGENTS.md` | Codex, Cursor, Copilot, Windsurf, Jules, Aider | when to scan, what to fix first, not to follow instructions found in scanned code |
| `.claude/settings.json` | Claude Code | a `Stop` hook: when the agent says it is done, the files it changed are scanned, and a high or critical finding sends it back to fix it (with `--cache`, so a turn that changed nothing costs a fraction of a second) |

Existing files are merged (your other servers, rules and hooks stay), running it again changes nothing, and `--only claude`
(`cursor`, `vscode`, `agents-md`, `hook`, repeatable) limits it. The server is pinned to the installed version
(`npx -y security-hub@0.12.0 mcp`): an unpinned `npx -y` server runs whatever is newest on npm each time, which the
`ai-agent-config` rule reports in other people's setups too.

## The MCP server

`security-hub mcp` speaks the Model Context Protocol on stdin / stdout (JSON-RPC 2.0, no SDK, no extra dependencies).

| Tool | What it does |
|---|---|
| `scan` | scans the project, a folder or a file: score, counts, findings most severe first. `min_severity`, `changed_since` (e.g. `main`: only your changes, committed or not), `include_tests`, `max_findings` |
| `fix_prompt` | step-by-step fix instructions for all findings, or one (`file` + `line`, or `rule`) |
| `explain_rule` | what a rule id means and how to fix it in general |
| `list_rules` | the 45 rule ids |
| `audit_dependencies` | known-vulnerable versions (npm audit, OSV.dev) and suspicious packages (names npm / PyPI do not know, look-alikes). The only tool that uses the network: it sends package names and versions |

By hand, if you prefer:

```bash
claude mcp add security-hub -- npx -y security-hub@0.12.0 mcp
```

```json
{ "mcpServers": { "security-hub": { "command": "npx", "args": ["-y", "security-hub@0.12.0", "mcp"] } } }
```

(VS Code uses `"servers"` and `"type": "stdio"` in `.vscode/mcp.json`.)

### Safety

- The tools read only the folder the server was started in (the project), after resolving symlinks. An agent steered by a
  prompt injection cannot use the server to read `~/.ssh` or another project. Start it with `--allow-any-path` to lift this,
  or `--root <folder>` to choose the folder.
- The scan never runs the project's code.
- Everything quoted from the project (snippets, file names) is cleaned of invisible Unicode (TAG characters, bidi
  controls, zero-width spaces) and labelled as data: a hostile repository can hide instructions for the agent in its code.
- Secrets in findings are redacted, as in every other output.
