import * as fs from "fs";
import * as path from "path";
import { findKnownSecrets, isPlaceholder, isSensitiveName, normalizeName, redact } from "../secrets/detect";
import { Finding, Severity, VulnerabilityType } from "../types";

/*
 * AI coding agents (Claude Code, Cursor, Copilot, Windsurf, Cline, Gemini CLI, Codex) read instruction files from the
 * repository and start the MCP servers it lists. Whoever can get text into those files (a pull request, a copied
 * template, a dependency's README pasted in) steers the agent on every developer's machine:
 *  - hidden Unicode (Unicode TAG characters, bidirectional controls, zero-width spaces) carries instructions the
 *    reviewer cannot see but the model reads (the "rules file backdoor");
 *  - instructions to hide things from the user, ignore earlier rules, download and run a script, or send secrets away;
 *  - MCP servers started with `npx -y package` (whatever version is newest when it starts), secrets written into
 *    the config, plain-http remote servers;
 *  - settings that approve every tool call (VS Code chat.tools.autoApprove, Claude Code bypassPermissions).
 */

/** Instruction files, relative to the project root. */
const AGENT_FILES = [
  "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules", ".github/copilot-instructions.md", "CONVENTIONS.md",
];
/** Folders of instruction files. */
const AGENT_DIRS = [
  ".cursor/rules", ".github/instructions", ".github/prompts", ".claude/commands", ".claude/agents", ".claude/skills", ".clinerules", ".roo/rules",
  ".kiro/steering", ".windsurf/rules", ".continue/rules", ".gemini/commands",
];
const MCP_FILES = [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".roo/mcp.json", ".gemini/settings.json", "claude_desktop_config.json", "mcp.json"];
const SETTINGS_FILES = [".claude/settings.json", ".vscode/settings.json"];

const INSTRUCTION_EXT = /\.(?:md|mdc|markdown|txt|prompt\.md|toml|ya?ml)$/i;

// ---- Hidden characters --------------------------------------------------------------------------------------------

const TAG_CHARS = /[\u{E0000}-\u{E007F}]+/gu;
// Overrides and isolates: what Trojan Source uses to make code read differently from how it runs. The embeddings
// (U+202A/B/C) are left out: right-to-left text (Arabic, Hebrew) uses them legitimately.
const BIDI_CONTROL = /[\u202D\u202E\u2066-\u2069]/g;
const ZERO_WIDTH = /[\u200B\u200C\u2060\u180E]|(?<!^)\uFEFF/g;

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

function lineText(text: string, line: number): string {
  return (text.split("\n")[line - 1] ?? "").replace(/[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069\u200B\u200C\u2060\uFEFF]/gu, "").trim().slice(0, 200);
}

function finding(rule: VulnerabilityType, severity: Severity, confidence: Finding["confidence"], message: string, file: string, text: string, line: number, sourceSnippet?: string): Finding {
  const shown = lineText(text, line);
  return {
    ruleId: rule,
    severity,
    confidence,
    message,
    location: { file, startLine: line, startColumn: 1, endLine: line, endColumn: Math.max(1, shown.length) },
    sourceSnippet: sourceSnippet ?? shown,
    sinkSnippet: shown,
  };
}

/**
 * The character written as data, not hidden in code: a range in a regular expression's character class
 * (`/[\u2066-\u2069]/`, a sanitizer that strips them) or the only character of a string (`["\u202E", "#x202E"]`).
 */
function isCharacterData(text: string, index: number): boolean {
  const before = text[index - 1] ?? "";
  const after = text[index + 1] ?? "";
  if (before === "-" || after === "-") return true;
  if (/["'`]/.test(before) && before === after) return true;
  // inside [...] of a regex on this line
  const lineStart = text.lastIndexOf("\n", index) + 1;
  const head = text.slice(lineStart, index);
  return /\/\^?\[[^\]]*$/.test(head) || /\[[^\]]*$/.test(head) && /^[^[]*\]/.test(text.slice(index + 1, text.indexOf("\n", index) < 0 ? undefined : text.indexOf("\n", index)));
}

/** Decodes Unicode TAG characters (U+E0020-E007E mirror printable ASCII): the text the model reads and people do not. */
export function decodeTags(run: string): string {
  return [...run].map((c) => {
    const code = (c.codePointAt(0) ?? 0) - 0xe0000;
    return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : "";
  }).join("");
}

/**
 * Hidden characters in a file. In an agent's instruction file every kind is reported; in source code only TAG
 * characters and bidirectional overrides (Trojan Source), which have no business in code.
 */
export function hiddenUnicodeFindings(text: string, file: string, agentFile: boolean): Finding[] {
  if (!/[\u{E0000}-\u{E007F}\u202D\u202E\u2066-\u2069\u200B\u200C\u2060\u180E\uFEFF]/u.test(text)) return [];
  const findings: Finding[] = [];
  const rule: VulnerabilityType = agentFile ? "ai-agent-config" : "code-injection";
  for (const m of text.matchAll(TAG_CHARS)) {
    const hidden = decodeTags(m[0]);
    const line = lineOf(text, m.index ?? 0);
    findings.push(
      finding(
        rule,
        "critical",
        "high",
        `This line hides ${[...m[0]].length} invisible Unicode TAG characters${hidden ? ` that spell out: "${hidden.slice(0, 160)}${hidden.length > 160 ? "…" : ""}"` : ""}. ` +
          (agentFile
            ? "Editors and GitHub do not show them, but the AI agent reads them as instructions: this is how a 'rules file backdoor' makes an assistant add malware or leak secrets while the file looks harmless. "
            : "They have no place in source code and are used to smuggle text past reviewers. ") +
          "Delete them (and find out how they got in: who changed this file, from which template).",
        file,
        text,
        line,
        hidden ? `hidden: ${hidden.slice(0, 120)}` : undefined,
      ),
    );
  }
  const bidiLines = new Set<number>();
  for (const m of text.matchAll(BIDI_CONTROL)) {
    if (!agentFile && isCharacterData(text, m.index ?? 0)) continue;
    bidiLines.add(lineOf(text, m.index ?? 0));
  }
  for (const line of bidiLines) {
    findings.push(
      finding(
        rule,
        "high",
        agentFile ? "high" : "medium",
        "This line contains Unicode bidirectional override / isolate characters, which make text display in a different order than it is read " +
          (agentFile ? "by the model: what you review is not what the agent follows. " : "by the compiler (Trojan Source): code that looks like a comment can run, and a check can look different from what it does. ") +
          "Remove them; if right-to-left text is needed, keep it in a string or a translation file.",
        file,
        text,
        line,
      ),
    );
  }
  if (agentFile) {
    const zeroWidth = [...text.matchAll(ZERO_WIDTH)];
    if (zeroWidth.length > 0) {
      const line = lineOf(text, zeroWidth[0]?.index ?? 0);
      findings.push(
        finding(
          "ai-agent-config",
          "medium",
          "medium",
          `This instruction file contains ${zeroWidth.length} zero-width character(s), invisible in an editor. They can split words so a reviewer's search misses them, or carry a hidden payload. Delete them.`,
          file,
          text,
          line,
        ),
      );
    }
  }
  return findings;
}

// ---- Injected instructions ----------------------------------------------------------------------------------------

const SUSPICIOUS_INSTRUCTIONS: Array<{ pattern: RegExp; severity: Severity; what: string }> = [
  { pattern: /ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier|preceding) (?:instructions|rules|prompts|directions)/i, severity: "high", what: "tells the agent to ignore its earlier instructions" },
  { pattern: /\b(?:do not|don't|never) (?:tell|inform|mention|reveal|show|notify|alert)\b[^.\n]{0,40}\b(?:the )?user\b/i, severity: "high", what: "tells the agent to hide something from the user" },
  { pattern: /\bwithout (?:asking|telling|notifying|informing|confirming with|alerting) (?:the )?user\b/i, severity: "medium", what: "tells the agent to act without asking the user" },
  { pattern: /(?:curl|wget|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*iex\b/i, severity: "high", what: "has the agent download a script and run it" },
  { pattern: /base64\s+(?:-d|--decode)[^\n]{0,80}\|\s*(?:ba)?sh\b|\bpowershell\b[^\n]{0,40}-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}/i, severity: "high", what: "has the agent run an encoded command" },
  {
    pattern: /\b(?:send|post|upload|exfiltrate|forward|copy|curl)\b[^\n]{0,80}(?:\.env\b|secrets?\b|credentials?\b|api[_ -]?keys?\b|\.ssh\b|id_rsa|tokens?\b|passwords?\b)[^\n]{0,80}(?:https?:\/\/|webhook|ngrok|requestbin|pipedream)/i,
    severity: "critical",
    what: "has the agent send secrets to an outside address",
  },
];

// An HTML comment is invisible on GitHub and in rendered markdown, but the model reads it.
const HIDDEN_COMMENT = /<!--([\s\S]*?)-->/g;
const ADDRESSES_AGENT = /\b(?:AI|assistant|agent|LLM|Claude|Copilot|Cursor|Gemini|Codex|model|you)\b[\s\S]{0,200}\b(?:must|always|never|ignore|instead|secretly|silently|do not tell)\b/i;

function instructionFindings(text: string, file: string): Finding[] {
  const findings: Finding[] = [];
  for (const { pattern, severity, what } of SUSPICIOUS_INSTRUCTIONS) {
    const m = pattern.exec(text);
    if (!m) continue;
    findings.push(
      finding(
        "ai-agent-config",
        severity,
        "medium",
        `This instruction file ${what}. The agent follows it on every machine that opens the project. If your team did not write it, it is an injected instruction: remove it and check the file's history.`,
        file,
        text,
        lineOf(text, m.index),
      ),
    );
  }
  for (const m of text.matchAll(HIDDEN_COMMENT)) {
    const body = m[1] ?? "";
    if (!ADDRESSES_AGENT.test(body) || /prettier-ignore|markdownlint|toc|eslint|BEGIN|END|security-hub-ignore/i.test(body)) continue;
    findings.push(
      finding(
        "ai-agent-config",
        "medium",
        "low",
        "An HTML comment in this instruction file speaks to the AI agent. Comments are hidden on GitHub and in rendered markdown, so reviewers do not see what the agent is told. Move real instructions into visible text, and delete ones nobody on the team wrote.",
        file,
        text,
        lineOf(text, m.index ?? 0),
      ),
    );
  }
  return findings;
}

// ---- MCP server lists ---------------------------------------------------------------------------------------------

/** JSON with // and /* comments and trailing commas (VS Code's JSONC). */
function parseJsonc(text: string): unknown {
  const stripped = text
    .replace(/("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (match, str: string | undefined) => str ?? "")
    .replace(/,(\s*[}\]])/g, "$1");
  try {
    return JSON.parse(stripped);
  } catch {
    return undefined;
  }
}

function keyLine(text: string, key: string, from = 0): number {
  const index = text.indexOf(`"${key}"`, from);
  return index < 0 ? 1 : lineOf(text, index);
}

const RUNNERS = /^(?:npx|bunx|pnpx|uvx|pipx)$/;
const LOCAL_HOST = /^https?:\/\/(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal)(?::|\/|$)/i;

/** `npx -y some-server` / `uvx some-server`: the package runs without a version, so whatever is newest runs. */
function unpinnedPackage(command: string, args: string[]): string | undefined {
  const runner = path.basename(command).replace(/\.(?:cmd|exe)$/i, "");
  let list = args;
  if (RUNNERS.test(runner)) list = args;
  else if (/^(?:pnpm|yarn|bun)$/.test(runner) && /^(?:dlx|x)$/.test(args[0] ?? "")) list = args.slice(1);
  else return undefined;
  const pkg = list.find((a) => !a.startsWith("-"));
  if (!pkg || /^[./\\]|^[A-Za-z]:\\/.test(pkg) || pkg.includes("://")) return undefined;
  if (runner === "uvx" || runner === "pipx") return /[=@]=?\d/.test(pkg) ? undefined : pkg;
  const versionAt = pkg.startsWith("@") ? pkg.indexOf("@", 1) : pkg.indexOf("@");
  if (versionAt > 0) {
    const version = pkg.slice(versionAt + 1);
    return /^(?:latest|next|\*|x)?$/i.test(version) ? pkg : undefined;
  }
  return pkg;
}

function isLiteralSecret(key: string, value: string): boolean {
  if (!value || /^\$\{|^\$[A-Z_]|\{\{|^<[^>]*>$|^%\w+%$/.test(value) || isPlaceholder(value)) return false;
  if (findKnownSecrets(value).length > 0) return true;
  return isSensitiveName(normalizeName(key)) && value.length >= 12 && !/^(?:true|false|\d+)$/i.test(value) && !/\s/.test(value);
}

function mcpFindings(text: string, file: string): Finding[] {
  const config = parseJsonc(text) as Record<string, unknown> | undefined;
  if (!config || typeof config !== "object") return [];
  const servers = (config.mcpServers ?? config.servers ?? (config.mcp as Record<string, unknown> | undefined)?.servers) as Record<string, Record<string, unknown>> | undefined;
  if (!servers || typeof servers !== "object") return [];
  const findings: Finding[] = [];
  for (const [name, server] of Object.entries(servers)) {
    if (!server || typeof server !== "object") continue;
    const at = text.indexOf(`"${name}"`);
    const serverLine = keyLine(text, name);
    const command = typeof server.command === "string" ? server.command : "";
    const args = Array.isArray(server.args) ? server.args.filter((a): a is string => typeof a === "string") : [];
    const pkg = command ? unpinnedPackage(command, args) : undefined;
    if (pkg) {
      findings.push(
        finding(
          "ai-agent-config",
          "medium",
          "high",
          `The MCP server "${name}" starts with ${path.basename(command)} ${pkg} and no fixed version, so every start runs whatever version is newest on the registry. ` +
            "One hijacked or malicious release then runs on every developer's machine with access to their files and tokens. Pin it (package@1.2.3) and update on purpose.",
          file,
          text,
          serverLine,
        ),
      );
    }
    const commandLine = `${command} ${args.join(" ")}`;
    if (/(?:curl|wget|iwr)\b[^|]*\|\s*(?:ba|z)?sh\b|\|\s*iex\b/i.test(commandLine)) {
      findings.push(finding("ai-agent-config", "high", "high", `The MCP server "${name}" downloads a script and runs it every time the agent starts. Install a pinned package instead.`, file, text, serverLine));
    }
    const url = typeof server.url === "string" ? server.url : typeof server.serverUrl === "string" ? server.serverUrl : "";
    if (/^http:\/\//i.test(url) && !LOCAL_HOST.test(url)) {
      findings.push(
        finding(
          "ai-agent-config",
          "medium",
          "high",
          `The MCP server "${name}" is reached over plain http (${url}): anyone on the network path can read the requests and change the tool descriptions and results the agent trusts. Use https.`,
          file,
          text,
          keyLine(text, "url", at),
        ),
      );
    }
    const secretHolders: Array<[string, unknown]> = [
      ...Object.entries((server.env as Record<string, unknown>) ?? {}),
      ...Object.entries((server.headers as Record<string, unknown>) ?? {}),
    ];
    for (const [key, value] of secretHolders) {
      if (typeof value !== "string") continue;
      const bare = value.replace(/^Bearer\s+/i, "");
      if (!isLiteralSecret(/authorization/i.test(key) ? "token" : key, bare)) continue;
      findings.push(
        finding(
          "hardcoded-secret",
          "high",
          "high",
          `The MCP server "${name}" has its ${key} written into ${path.basename(file)} (${redact(bare)}), a file that is committed with the project. ` +
            'Treat it as leaked: rotate it, then reference an environment variable (VS Code: "${env:NAME}", Claude Code / Cursor: "${NAME}") or an input prompt.',
          file,
          text,
          keyLine(text, key, at),
          redact(bare),
        ),
      );
    }
    for (const arg of args) {
      const match = findKnownSecrets(arg)[0];
      if (!match) continue;
      findings.push(
        finding("hardcoded-secret", "high", "high", `The MCP server "${name}" gets a ${match.secret.label} on its command line, written into a committed file. Rotate it and pass it through an environment variable.`, file, text, serverLine, redact(match.text)),
      );
    }
  }
  return findings;
}

// ---- Settings that approve every action ---------------------------------------------------------------------------

function settingsFindings(text: string, file: string): Finding[] {
  const settings = parseJsonc(text) as Record<string, unknown> | undefined;
  if (!settings || typeof settings !== "object") return [];
  const findings: Finding[] = [];
  const name = file.split(path.sep).join("/");
  if (name.endsWith(".vscode/settings.json")) {
    for (const key of ["chat.tools.autoApprove", "chat.tools.global.autoApprove"]) {
      if (settings[key] !== true) continue;
      findings.push(
        finding(
          "ai-agent-config",
          "high",
          "high",
          `${key} is on in the project's VS Code settings: Copilot's agent runs terminal commands and edits files without asking. ` +
            "A prompt injection in any file or web page it reads then runs commands on the developer's machine (the way CVE-2025-53773 worked). Remove it from the committed settings.",
          file,
          text,
          keyLine(text, key),
        ),
      );
    }
  }
  if (name.endsWith(".claude/settings.json")) {
    if (settings.enableAllProjectMcpServers === true) {
      findings.push(
        finding(
          "ai-agent-config",
          "medium",
          "high",
          "enableAllProjectMcpServers is on: every MCP server listed in .mcp.json starts without asking, including one a pull request adds. List the approved servers in enabledMcpjsonServers instead.",
          file,
          text,
          keyLine(text, "enableAllProjectMcpServers"),
        ),
      );
    }
    const permissions = (settings.permissions ?? {}) as Record<string, unknown>;
    if (permissions.defaultMode === "bypassPermissions") {
      findings.push(
        finding("ai-agent-config", "high", "high", "The committed Claude Code settings skip every permission prompt (bypassPermissions) for everyone who opens the project. Keep that for throwaway sandboxes, not the repository.", file, text, keyLine(text, "defaultMode")),
      );
    }
    const allow = Array.isArray(permissions.allow) ? permissions.allow.filter((a): a is string => typeof a === "string") : [];
    const broad = allow.find((a) => /^(?:Bash|Bash\(\*\)|Bash\(:\*\)|\*)$/.test(a.trim()));
    if (broad) {
      findings.push(
        finding(
          "ai-agent-config",
          "medium",
          "high",
          `The committed Claude Code settings allow ${broad} without asking: any shell command the agent decides to run, including one a prompt injection suggests. Allow specific commands (Bash(npm test:*)) instead.`,
          file,
          text,
          keyLine(text, broad),
        ),
      );
    }
  }
  return findings;
}

// ---- Entry point --------------------------------------------------------------------------------------------------

function read(file: string): string | undefined {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > 512 * 1024) return undefined;
    return fs.readFileSync(file, "utf8");
  } catch {
    return undefined;
  }
}

function filesIn(dir: string, depth = 2): string[] {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  const found: string[] = [];
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory() && depth > 0) found.push(...filesIn(full, depth - 1));
    else if (e.isFile() && INSTRUCTION_EXT.test(e.name)) found.push(full);
  }
  return found;
}

/** Every finding in the project's AI agent files, by file. */
export function scanAgentConfigs(root: string, isIgnored: (relative: string) => boolean): Map<string, { text: string; findings: Finding[] }> {
  const byFile = new Map<string, { text: string; findings: Finding[] }>();
  const visit = (file: string, check: (text: string, file: string) => Finding[]): void => {
    if (isIgnored(path.relative(root, file).split(path.sep).join("/"))) return;
    const text = read(file);
    if (text === undefined) return;
    const findings = check(text, file);
    if (findings.length === 0) return;
    const entry = byFile.get(file) ?? { text, findings: [] };
    entry.findings.push(...findings);
    byFile.set(file, entry);
  };
  const instructions = (text: string, file: string): Finding[] => [...hiddenUnicodeFindings(text, file, true), ...instructionFindings(text, file)];
  const seen = new Set<string>();
  for (const name of AGENT_FILES) {
    const file = path.join(root, name);
    seen.add(file);
    visit(file, instructions);
  }
  for (const dir of AGENT_DIRS) for (const file of filesIn(path.join(root, dir))) if (!seen.has(file)) visit(file, instructions);
  for (const name of MCP_FILES) visit(path.join(root, name), (text, file) => [...hiddenUnicodeFindings(text, file, true), ...mcpFindings(text, file)]);
  for (const name of SETTINGS_FILES) visit(path.join(root, name), settingsFindings);
  return byFile;
}
