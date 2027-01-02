"use strict";
// Entry point of the Security Testing Hub GitHub Action (see ../action.yml).
// Plain Node, no dependencies, no build step: the action runs straight from this repository.
//
// Flow: install/load the scanner -> scan the WHOLE project -> narrow the report to the files
// a pull request changed -> annotations + job summary + (optional) sticky PR comment + SARIF
// -> report pass/fail through outputs. Failing the job is left to the last step of action.yml
// so the comment and the SARIF upload still happen when the gate trips.

const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

const VERSION_PATTERN = /^(latest|local|\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;
const SEVERITIES = ["low", "medium", "high", "critical"];
const COMMENT_PAGES = 5;

function parseList(text) {
  return (text || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("#"));
}

function parseBool(value, fallback) {
  if (value === undefined || value === "") return fallback;
  return /^(true|1|yes)$/i.test(String(value).trim());
}

function parseSeverity(value, name) {
  const normalized = (value || "").trim().toLowerCase();
  if (normalized === "") return undefined;
  if (!SEVERITIES.includes(normalized)) {
    throw new Error(`Input "${name}" must be one of ${SEVERITIES.join(", ")} (got "${value}").`);
  }
  return normalized;
}

function loadScanner(env, deps) {
  const version = (env.INPUT_VERSION || "latest").trim();
  if (!VERSION_PATTERN.test(version)) {
    throw new Error(`Input "version" must be "latest", "local" or an exact version like 0.5.0 (got "${version}").`);
  }
  if (deps.scanner) return deps.scanner;
  if (version === "local") {
    // Used by this repository's own workflow: scan with the freshly built checkout.
    return require(path.join(env.GITHUB_WORKSPACE || process.cwd(), "packages", "scanner"));
  }
  const prefix = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), "security-hub-"));
  deps.log(`Installing security-hub-scanner@${version} ...`);
  deps.exec("npm", ["install", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", prefix, `security-hub-scanner@${version}`]);
  return require(path.join(prefix, "node_modules", "security-hub-scanner"));
}

/** Makes `origin/<base>` available with enough history for a merge-base diff. */
function ensureBaseRef(base, deps) {
  const ref = `refs/remotes/origin/${base}`;
  try {
    deps.exec("git", ["rev-parse", "--verify", "--quiet", ref]);
  } catch {
    deps.exec("git", ["fetch", "--no-tags", "origin", `+refs/heads/${base}:${ref}`]);
  }
  try {
    if (deps.exec("git", ["rev-parse", "--is-shallow-repository"]).trim() === "true") {
      deps.exec("git", ["fetch", "--no-tags", "--unshallow", "origin"]);
    }
  } catch (err) {
    deps.log(`::warning::Could not fetch full history (${firstLine(err)}); changed-file detection may be incomplete.`);
  }
  return `origin/${base}`;
}

// The files that hide findings: a pull request that edits them can make its own problems disappear.
const SUPPRESSION_FILES = new Set([".security-hub-baseline.json", ".security-hub-ignore", ".security-hub.json"]);
// the scanner's own directive (packages/scanner/src/suppress.ts)
const IGNORE_DIRECTIVE = /(?:\/\/|\/\*|\*|#|--)\s*security-hub-ignore\b([^\n]*)/;

/**
 * What this pull request does to suppressions: `security-hub-ignore` comments on added lines, and edits to the files above.
 * Paths are relative to the repository root, as git prints them.
 */
function suppressionChanges(baseRef, deps) {
  const diff = deps.exec("git", ["diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-renames", `${baseRef}...HEAD`]);
  const comments = [];
  const files = new Set();
  const added = new Map(); // file -> lines the pull request adds (the only lines a review suggestion may replace)
  let file;
  let line = 0;
  for (const text of diff.split("\n")) {
    if (text.startsWith("diff --git ")) {
      file = undefined;
      continue;
    }
    if (text.startsWith("+++ ")) {
      file = text === "+++ /dev/null" ? undefined : text.slice(4).replace(/^b\//, "");
      continue;
    }
    if (text.startsWith("--- ")) {
      const old = text.slice(4).replace(/^a\//, "");
      if (old !== "/dev/null" && SUPPRESSION_FILES.has(path.posix.basename(old))) files.add(old);
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(text);
    if (hunk) {
      line = Number(hunk[1]);
      continue;
    }
    if (!file) continue;
    if (SUPPRESSION_FILES.has(path.posix.basename(file))) files.add(file);
    if (text.startsWith("+")) {
      if (!added.has(file)) added.set(file, new Set());
      added.get(file).add(line);
      const directive = IGNORE_DIRECTIVE.exec(text.slice(1));
      if (directive) comments.push({ file, line, text: directive[0].trim().slice(0, 120) });
      line += 1;
    }
  }
  return { comments, files: [...files].sort(), added };
}

const SUGGESTION_MARKER = "<!-- security-hub:suggestion -->";
const MAX_SUGGESTIONS = 20;

/**
 * Review comments with a `suggestion` block for the findings `security-hub fix` can repair, on lines the pull request adds:
 * the author applies each with one click ("Commit suggestion"). Edits that move a secret are left out (they also write
 * .env, which a suggestion cannot), and so is anything outside the added lines.
 */
function reviewSuggestions(scanner, summary, workspace, top, added) {
  if (typeof scanner.planFixes !== "function" || !added || added.size === 0) return [];
  let plan;
  try {
    plan = scanner.planFixes(summary, workspace);
  } catch {
    return [];
  }
  const suggestions = [];
  for (const edit of plan.edits) {
    if (suggestions.length >= MAX_SUGGESTIONS) break;
    if (edit.secret) continue;
    const original = plan.originals[edit.file];
    if (typeof original !== "string") continue;
    const relative = path.relative(top, realpath(edit.file)).split(path.sep).join("/");
    const lines = added.get(relative);
    if (!lines) continue;
    const lineStart = original.lastIndexOf("\n", edit.start - 1) + 1;
    const endIndex = original.indexOf("\n", Math.max(edit.start, edit.end - 1));
    const lineEnd = endIndex < 0 ? original.length : endIndex;
    const first = original.slice(0, lineStart).split("\n").length;
    const last = first + original.slice(lineStart, lineEnd).split("\n").length - 1;
    let allAdded = true;
    for (let n = first; n <= last; n++) if (!lines.has(n)) allAdded = false;
    if (!allAdded) continue;
    const replacement = original.slice(lineStart, edit.start) + edit.text + original.slice(edit.end, lineEnd);
    if (replacement.includes("```")) continue; // would end the suggestion block early
    const comment = {
      path: relative,
      line: last,
      side: "RIGHT",
      body: `${SUGGESTION_MARKER}\n**Security Testing Hub:** ${edit.note}\n\n\`\`\`suggestion\n${replacement}\n\`\`\``,
    };
    if (first !== last) {
      comment.start_line = first;
      comment.start_side = "RIGHT";
    }
    suggestions.push(comment);
  }
  return suggestions;
}

/** Posts the suggestions as one review, skipping the ones an earlier run of this action already posted on the same line. */
async function postSuggestions(deps, env, repo, number, sha, suggestions) {
  if (suggestions.length === 0) return 0;
  const base = `${env.GITHUB_API_URL || "https://api.github.com"}/repos/${repo}/pulls/${number}`;
  const existing = await api(deps, env, "GET", `${base}/comments?per_page=100`);
  const posted = new Set(
    existing.filter((c) => typeof c.body === "string" && c.body.includes(SUGGESTION_MARKER) && c.user && c.user.type === "Bot").map((c) => `${c.path}:${c.line}:${c.body}`),
  );
  const fresh = suggestions.filter((s) => !posted.has(`${s.path}:${s.line}:${s.body}`));
  if (fresh.length === 0) return 0;
  await api(deps, env, "POST", `${base}/reviews`, {
    commit_id: sha,
    event: "COMMENT",
    body: `${SUGGESTION_MARKER}\nSecurity Testing Hub can fix ${fresh.length} finding(s) in this pull request: each comment below has a suggestion you can commit with one click. Check the change before you commit it.`,
    comments: fresh,
  });
  return fresh.length;
}

/** The baseline as it is on the base branch: entries a pull request adds must not hide that pull request's own findings. */
function baseBaseline(scanner, baseRef, scanRoot, deps) {
  // both sides through realpath: git prints the long form of a path that may reach us as a short or symlinked one
  const top = fs.realpathSync.native(deps.exec("git", ["rev-parse", "--show-toplevel"]).trim());
  const file = path.join(fs.realpathSync.native(scanRoot), scanner.BASELINE_FILE_NAME || ".security-hub-baseline.json");
  const relative = path.relative(top, file).split(path.sep).join("/");
  let text;
  try {
    text = deps.exec("git", ["show", `${baseRef}:${relative}`]);
  } catch {
    return undefined; // no baseline on the base branch yet
  }
  return scanner.parseBaseline(text, `${relative} on ${baseRef}`);
}

function realpath(file) {
  try {
    return fs.realpathSync.native(file);
  } catch {
    return path.resolve(file);
  }
}

// Workflow-command escaping (https://github.com/actions/toolkit/blob/main/packages/core/src/command.ts): file names and
// comment text come from the pull request, so they must not be able to end the command or start another one.
function escapeData(text) {
  return String(text).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function escapeProperty(text) {
  return escapeData(text).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

function suppressionReport(changes) {
  if (changes.comments.length === 0 && changes.files.length === 0) return "";
  const lines = ["", "### Suppressions changed in this pull request", ""];
  lines.push("Review these with the code they cover: a pull request can hide its own findings with them.", "");
  for (const c of changes.comments) lines.push(`- \`${c.file}:${c.line}\` adds \`${c.text.replace(/`/g, "'")}\``);
  for (const f of changes.files) lines.push(`- \`${f}\` is changed${/baseline/.test(f) ? " (the base branch's version of the baseline was used for this check)" : ""}`);
  return lines.join("\n") + "\n";
}

function firstLine(err) {
  return String((err && err.message) || err).split("\n")[0];
}

function readEvent(env) {
  try {
    return JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
  } catch {
    return {};
  }
}

function appendFile(file, text) {
  if (file) fs.appendFileSync(file, text);
}

async function api(deps, env, method, url, body) {
  const response = await deps.fetch(url, {
    method,
    headers: {
      authorization: `Bearer ${env.INPUT_GITHUB_TOKEN}`,
      accept: "application/vnd.github+json",
      "content-type": "application/json",
      "x-github-api-version": "2022-11-28",
      "user-agent": "security-testing-hub-action",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    const error = new Error(`GitHub API ${method} ${url.replace(/^https?:\/\/[^/]+/, "")} -> ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return response.json();
}

/** Creates the comment, or updates the one this action posted earlier (found by its hidden marker). */
async function upsertComment(deps, env, repo, number, body, marker) {
  const base = `${env.GITHUB_API_URL || "https://api.github.com"}/repos/${repo}/issues`;
  let existing;
  for (let page = 1; page <= COMMENT_PAGES && !existing; page++) {
    const comments = await api(deps, env, "GET", `${base}/${number}/comments?per_page=100&page=${page}`);
    // Only our own bot comment: a person pasting the marker must not get their comment rewritten.
    existing = comments.find((c) => typeof c.body === "string" && c.body.includes(marker) && c.user && c.user.type === "Bot");
    if (comments.length < 100) break;
  }
  if (existing) return api(deps, env, "PATCH", `${base}/comments/${existing.id}`, { body });
  return api(deps, env, "POST", `${base}/${number}/comments`, { body });
}

async function run(env, overrides = {}) {
  const deps = {
    log: (line) => console.log(line),
    exec: (command, args, options) =>
      execFileSync(command, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024, ...options }),
    fetch: (...args) => fetch(...args),
    ...overrides,
  };
  const scanner = loadScanner(env, deps);
  for (const required of ["scanPath", "filterSummary", "changedFiles", "toMarkdown", "toGithubAnnotations", "toSarifString", "computeScore"]) {
    if (typeof scanner[required] !== "function") {
      throw new Error(
        `The installed security-hub-scanner is too old for this action (missing ${required}). ` +
          `Use version 0.5.0 or newer: set the action's "version" input accordingly.`,
      );
    }
  }
  const workspace = path.resolve(env.GITHUB_WORKSPACE || process.cwd());
  const target = path.resolve(workspace, env.INPUT_PATH || ".");
  if (!fs.existsSync(target)) throw new Error(`Input "path" does not exist: ${env.INPUT_PATH}`);

  // The project's own settings (.security-hub.json); the action's inputs win over them. A scanner too old to know the file ignores it.
  const scanRoot = fs.statSync(target).isDirectory() ? target : path.dirname(target);
  const config = typeof scanner.loadConfig === "function" ? scanner.loadConfig(scanRoot).config : undefined;
  const failOn = parseSeverity(env.INPUT_FAIL_ON, "fail-on") || (config && config.failOn) || undefined;
  const minSeverity = parseSeverity(env.INPUT_SEVERITY, "severity") || (config && config.severity) || undefined;
  const event = readEvent(env);
  const isPullRequest = /^pull_request(_target)?$/.test(env.GITHUB_EVENT_NAME || "") && Boolean(event.pull_request);

  // 1. Which files does this change touch? (pull requests only)
  let changed;
  let scopeNote;
  const inWorkspace = { ...deps, exec: (c, a) => deps.exec(c, a, { cwd: workspace }) };
  const baseRef = isPullRequest && env.GITHUB_BASE_REF ? ensureBaseRef(env.GITHUB_BASE_REF, inWorkspace) : undefined;
  if (baseRef && parseBool(env.INPUT_CHANGED_ONLY, true)) {
    changed = scanner.changedFiles(target, baseRef);
    scopeNote = `Only the ${changed.length} file(s) changed in this pull request are listed; the whole project is scanned so flows across files are still found.`;
  }
  let suppressions = { comments: [], files: [] };
  if (baseRef) {
    try {
      suppressions = suppressionChanges(baseRef, inWorkspace);
    } catch (err) {
      deps.log(`::warning::Could not read this pull request's diff (${firstLine(err)}); suppressions it adds are not listed.`);
    }
  }

  // 2. Scan everything, then narrow the report.
  // `true` from the input wins; otherwise the project's setting decides (an input left at its default `false` cannot say "no").
  const includeTests = parseBool(env.INPUT_INCLUDE_TESTS, false) ? true : undefined;
  let raw = scanner.scanPath(target, { ignore: parseList(env.INPUT_IGNORE), includeTests, config });
  // Only directives that hid a finding matter: the text in a test fixture or a string literal hides nothing.
  if (suppressions.comments.length > 0) {
    const hiding = new Set(raw.results.filter((r) => r.suppressed > 0).map((r) => realpath(r.file)));
    let top = workspace;
    try {
      top = inWorkspace.exec("git", ["rev-parse", "--show-toplevel"]).trim();
    } catch {
      // not a git checkout: paths are relative to the workspace
    }
    suppressions.comments = suppressions.comments.filter((c) => hiding.has(realpath(path.resolve(top, c.file))));
  }
  // Findings the project already knew about when it adopted the scanner (.security-hub-baseline.json) are not reported again.
  // On a pull request the base branch's baseline counts, not the one in the pull request.
  if (parseBool(env.INPUT_BASELINE, true) && typeof scanner.loadBaseline === "function") {
    let known;
    if (baseRef && typeof scanner.parseBaseline === "function") {
      try {
        known = baseBaseline(scanner, baseRef, scanRoot, inWorkspace);
      } catch (err) {
        deps.log(`::warning::The base branch's baseline could not be read (${firstLine(err)}); no findings are hidden by a baseline in this check.`);
      }
    } else {
      known = scanner.loadBaseline(scanRoot)?.baseline;
    }
    if (known) raw = scanner.applyBaseline(raw, known, scanRoot);
  }
  const summary = scanner.filterSummary(raw, { minSeverity, files: changed });
  const score = scanner.computeScore(summary);
  const findings = summary.results.flatMap((r) => r.findings);
  deps.log(`Scanned ${summary.filesScanned} file(s): ${findings.length} finding(s), ${score.rated ? `score ${score.value}/100 (${score.label})` : "not rated (no source code was analysed)"}.`);
  // A clean result only covers what was read: say so in the run (other languages, skipped files, a wrong working directory).
  if (typeof scanner.coverageNotes === "function") for (const note of scanner.coverageNotes(summary)) deps.log(`::warning::${note}`);

  // 3. Inline annotations in the PR diff / the run page.
  for (const line of scanner.toGithubAnnotations(summary, { relativeTo: workspace })) deps.log(line);
  for (const c of suppressions.comments) {
    deps.log(`::warning file=${escapeProperty(c.file)},line=${c.line},title=${escapeProperty("Suppression added")}::${escapeData(`This pull request adds ${c.text}. Check that the finding it hides is really safe.`)}`);
  }

  // 4. Job summary and sticky PR comment.
  const sha = (event.pull_request && event.pull_request.head && event.pull_request.head.sha) || env.GITHUB_SHA;
  const server = env.GITHUB_SERVER_URL || "https://github.com";
  const markdown =
    scanner.toMarkdown(summary, {
      relativeTo: workspace,
      scopeNote,
      mascot: parseBool(env.INPUT_MASCOT, true),
      linkBase: env.GITHUB_REPOSITORY && sha ? `${server}/${env.GITHUB_REPOSITORY}/blob/${sha}` : undefined,
    }) + suppressionReport(suppressions);
  appendFile(env.GITHUB_STEP_SUMMARY, markdown + "\n");

  if (isPullRequest && parseBool(env.INPUT_COMMENT, true) && env.INPUT_GITHUB_TOKEN && env.GITHUB_REPOSITORY) {
    try {
      await upsertComment(deps, env, env.GITHUB_REPOSITORY, event.pull_request.number, markdown, scanner.MARKDOWN_MARKER);
    } catch (err) {
      // Pull requests from forks get a read-only token: that must not break the check itself.
      deps.log(`::warning::Could not post the pull request comment (${firstLine(err)}). The annotations and job summary are still available.`);
    }
  }

  // 4b. One-click fixes as review suggestions, on the lines the pull request adds.
  if (isPullRequest && parseBool(env.INPUT_SUGGESTIONS, true) && env.INPUT_GITHUB_TOKEN && env.GITHUB_REPOSITORY && suppressions.added) {
    try {
      let top = workspace;
      try {
        top = realpath(inWorkspace.exec("git", ["rev-parse", "--show-toplevel"]).trim());
      } catch {
        // not a git checkout
      }
      const count = await postSuggestions(deps, env, env.GITHUB_REPOSITORY, event.pull_request.number, sha, reviewSuggestions(scanner, summary, workspace, top, suppressions.added));
      if (count > 0) deps.log(`Posted ${count} fix suggestion(s) on the pull request.`);
    } catch (err) {
      deps.log(`::warning::Could not post fix suggestions (${firstLine(err)}).`);
    }
  }

  // 5. SARIF for GitHub code scanning (uploaded by a later step of action.yml).
  let sarifFile = "";
  if (parseBool(env.INPUT_SARIF, false)) {
    sarifFile = path.join(env.RUNNER_TEMP || os.tmpdir(), "security-testing-hub.sarif");
    fs.writeFileSync(sarifFile, scanner.toSarifString(summary.results, { relativeTo: workspace }));
  }

  // 6. Gate.
  const rank = { low: 0, medium: 1, high: 2, critical: 3 };
  const blocking = failOn ? findings.filter((f) => rank[f.severity] >= rank[failOn]) : [];
  if (blocking.length > 0) {
    deps.log(`::error::${blocking.length} finding(s) at or above "${failOn}" severity. Fix them, or mark reviewed ones with // security-hub-ignore.`);
  }

  const outputs = { score: String(score.value), findings: String(findings.length), failed: String(blocking.length > 0), "sarif-file": sarifFile };
  appendFile(env.GITHUB_OUTPUT, Object.entries(outputs).map(([key, value]) => `${key}=${value}\n`).join(""));
  return { outputs, summary, markdown };
}

module.exports = { reviewSuggestions, run, parseList, parseBool, parseSeverity, suppressionChanges, VERSION_PATTERN };

if (require.main === module) {
  run(process.env).catch((err) => {
    console.log(`::error::${String((err && err.message) || err).replace(/\r?\n/g, " ")}`);
    process.exitCode = 1;
  });
}
