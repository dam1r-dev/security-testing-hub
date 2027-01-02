import * as fs from "fs";
import * as path from "path";
import chalk from "chalk";
import { auditResults } from "./audit";
import { dependencyDirs, osvResults } from "./osv";
import { suspiciousDependencyResults } from "./slopsquat";
import {
  applyBaseline,
  BaselineError,
  ConfigError,
  emptyConfig,
  loadBaseline,
  loadConfig,
  scanPath, scanPathCached,
  toSarifString,
  toHtml,
  toMarkdown,
  toGithubAnnotations,
  toFixPrompt,
  fixPromptFor,
  changedFiles,
  filterSummary,
  SEVERITY_RANK,
  computeScore,
  coverageNotes,
  Finding,
  ScanResult,
  ScanSummary,
  Severity,
  ScoreColor,
} from "security-hub-scanner";

export interface ScanCommandOptions {
  /** Answer an unchanged project from the last result (the agent hook asks after every turn). */
  cache?: boolean;
  format: "text" | "json" | "sarif" | "html" | "markdown" | "github" | "prompt";
  out?: string;
  severity?: Severity;
  failOn?: Severity;
  /** Extra path patterns to skip (on top of `.security-hub-ignore`). */
  ignore?: string[];
  /** Also scan test folders and *.test.* / *.spec.* files. */
  includeTests?: boolean;
  /** Report only findings in files changed since this git ref (the whole project is still scanned). */
  changedSince?: string;
  /** Also check the dependencies against npm's advisory database (runs `npm audit`: this is the one network call). */
  audit?: boolean;
  /** A settings file other than `.security-hub.json`, or `false` to ignore the one in the project. */
  config?: string | false;
  /** A baseline file other than `.security-hub-baseline.json`, or `false` to report existing findings too. */
  baseline?: string | false;
  /** With `--format json`: add the "fix with AI" prompt to every finding (what the VS Code extension shows). */
  prompts?: boolean;
}

const SCORE_COLOR_CHALK: Record<ScoreColor, (text: string) => string> = {
  green: chalk.bgGreen.black.bold,
  yellow: chalk.bgYellow.black.bold,
  red: chalk.bgRed.white.bold,
};

const SEVERITY_COLOR: Record<Severity, (text: string) => string> = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow,
  low: chalk.gray,
};

function renderText(summary: ScanSummary): string {
  const lines: string[] = [];
  for (const result of summary.results) {
    if (result.parseError) {
      lines.push(chalk.yellow(`⚠  ${result.file}: ${result.parseError}`));
    }
    for (const finding of result.findings) {
      lines.push(renderFinding(finding));
    }
  }
  lines.push("");
  const outside = summary.filteredOutCount ? ` (+${summary.filteredOutCount} in unchanged files, not shown)` : "";
  const hidden = summary.suppressedCount ? ` (${summary.suppressedCount} hidden by security-hub-ignore comments)` : "";
  lines.push(
    chalk.bold(
      `Scanned ${summary.filesScanned} file(s) in ${summary.durationMs}ms — ${summary.findingsCount} finding(s)${outside}${hidden}.`,
    ),
  );
  if (summary.disabledCount) lines.push(chalk.dim(`${summary.disabledCount} finding(s) not shown: their rules are disabled in .security-hub.json.`));
  if (summary.baselinedCount) lines.push(chalk.dim(`${summary.baselinedCount} existing finding(s) hidden by the baseline: only new ones are shown.`));
  if (summary.staleBaselineCount) {
    const entries = summary.staleBaselineCount === 1 ? "entry" : "entries";
    lines.push(chalk.dim(`${summary.staleBaselineCount} baseline ${entries} no longer match anything (fixed or changed): run \`security-hub baseline\` to refresh.`));
  }

  const score = computeScore(summary);
  const badge = score.rated ? SCORE_COLOR_CHALK[score.color](` ${score.value}/100 — ${score.label} `) : chalk.bgYellow.black(" not rated — no source code was analysed ");
  for (const note of coverageNotes(summary)) lines.push(chalk.yellow(`⚠  ${note}`));
  const breakdown =
    `critical ${score.bySeverity.critical} · high ${score.bySeverity.high} · ` +
    `medium ${score.bySeverity.medium} · low ${score.bySeverity.low}`;
  lines.push(`${badge}  ${chalk.dim(breakdown)}`);

  return lines.join("\n");
}

function renderFinding(finding: Finding): string {
  const color = SEVERITY_COLOR[finding.severity];
  const location = `${finding.location.file}:${finding.location.startLine}:${finding.location.startColumn}`;
  return [
    `${color(` ${finding.severity.toUpperCase()} `)} ${chalk.bold(finding.ruleId)}  ${chalk.dim(location)}`,
    `  ${finding.message}`,
    `  ${chalk.dim("sink:")} ${finding.sinkSnippet}`,
    "",
  ].join("\n");
}

function writeOutput(content: string, outFile?: string): void {
  if (!outFile) {
    process.stdout.write(content + "\n");
    return;
  }
  fs.writeFileSync(outFile, content, "utf8");
  process.stderr.write(chalk.green(`Written to ${path.resolve(outFile)}\n`));
}

const DEFAULT_HTML_REPORT_FILE = "security-report.html";

/** Runs a scan and prints/writes results. Returns the process exit code. */
export function runScan(targetPath: string, options: ScanCommandOptions): number {
  if (!fs.existsSync(targetPath)) {
    process.stderr.write(chalk.red(`Path not found: ${targetPath}\n`));
    return 2;
  }

  let changed: string[] | undefined;
  if (options.changedSince) {
    try {
      changed = changedFiles(fs.statSync(targetPath).isDirectory() ? targetPath : path.dirname(targetPath), options.changedSince);
    } catch (err) {
      process.stderr.write(chalk.red(`${(err as Error).message}\n`));
      return 2;
    }
  }

  const scanRoot = path.resolve(fs.statSync(targetPath).isDirectory() ? targetPath : path.dirname(targetPath));
  let config;
  let baseline;
  try {
    config = options.config === false ? emptyConfig() : loadConfig(scanRoot, options.config).config;
    baseline = options.baseline === false ? undefined : loadBaseline(scanRoot, options.baseline)?.baseline;
  } catch (err) {
    if (err instanceof ConfigError || err instanceof BaselineError) {
      process.stderr.write(chalk.red(`${err.message}\n`));
      return 2;
    }
    throw err;
  }
  const severity = options.severity ?? config.severity;
  const failOn = options.failOn ?? config.failOn;

  // The scan always covers the whole project (a call in a changed file can reach a query in
  // an untouched one); --changed-since only narrows what is reported.
  const scanOptions = { ignore: options.ignore, includeTests: options.includeTests, config };
  let rawSummary = options.cache ? scanPathCached(targetPath, scanOptions).summary : scanPath(targetPath, scanOptions);
  if (options.audit) {
    const projectDir = path.resolve(fs.statSync(targetPath).isDirectory() ? targetPath : path.dirname(targetPath));
    // npm projects go through `npm audit`; Go, Python, PHP, Rust, Ruby and Java through OSV.dev
    // (in every folder that holds a package.json, so a frontend/ next to a backend/ is checked too)
    const npmDirs = dependencyDirs(projectDir).filter((dir) => fs.existsSync(path.join(dir, "package.json")));
    const npm = npmDirs.map((dir) => {
      const result = auditResults(dir);
      const where = path.relative(projectDir, dir).split(path.sep).join("/");
      return { results: result.results, warning: result.warning && where ? result.warning.replace(/^--audit: /, `--audit (${where}): `) : result.warning };
    });
    const osv = osvResults(projectDir);
    // packages that do not exist (names an AI invented), imitate a popular name, or almost nobody uses
    const suspicious = suspiciousDependencyResults(projectDir);
    const warnings = [...npm.map((n) => n.warning), ...osv.warnings, ...suspicious.warnings].filter((w): w is string => !!w);
    const results: ScanResult[] = [...npm.flatMap((n) => n.results), ...osv.results, ...suspicious.results];
    if (warnings.length === 0 && npmDirs.length === 0 && osv.checked === 0) {
      warnings.push("--audit: no dependency list found here (package-lock.json, go.mod, requirements.txt, poetry.lock, composer.lock, Cargo.lock, Gemfile.lock, pom.xml...).");
    }
    for (const warning of warnings) process.stderr.write(chalk.yellow(`${warning}\n`));
    rawSummary.results.push(...results);
    rawSummary.filesScanned += results.length;
    rawSummary.findingsCount += results.reduce((sum, r) => sum + r.findings.length, 0);
  }
  if (baseline) rawSummary = applyBaseline(rawSummary, baseline, scanRoot);
  const summary = filterSummary(rawSummary, { minSeverity: severity, files: changed });

  let output: string;
  let outFile = options.out;
  if (options.format === "sarif") {
    output = toSarifString(summary.results, { relativeTo: path.resolve(process.cwd()) });
  } else if (options.format === "json") {
    const shown = options.prompts
      ? { ...summary, results: summary.results.map((r) => ({ ...r, findings: r.findings.map((f) => ({ ...f, fixPrompt: fixPromptFor(f, { relativeTo: path.resolve(process.cwd()) }) })) })) }
      : summary;
    output = JSON.stringify({ ...shown, score: computeScore(summary) }, null, 2);
  } else if (options.format === "html") {
    output = toHtml(summary, targetPath);
    outFile = outFile ?? DEFAULT_HTML_REPORT_FILE; // always a file — printing raw HTML to a terminal isn't useful
  } else if (options.format === "markdown") {
    const scopeNote = changed ? `Only files changed since \`${options.changedSince}\` are listed (${changed.length} changed).` : undefined;
    output = toMarkdown(summary, { relativeTo: path.resolve(process.cwd()), scopeNote });
  } else if (options.format === "prompt") {
    output = toFixPrompt(summary, { relativeTo: path.resolve(process.cwd()) }) || "No findings: nothing to fix.";
  } else if (options.format === "github") {
    output = toGithubAnnotations(summary, { relativeTo: path.resolve(process.cwd()) }).join("\n");
  } else {
    output = renderText(summary);
  }

  writeOutput(output, outFile);

  // A gate over nothing is not a pass: the wrong folder, or a project in a language without rules, must not turn a CI job green.
  if (failOn && summary.coverage && summary.coverage.analyzed === 0) {
    console.error(chalk.red("--fail-on cannot be checked: no JavaScript, TypeScript, Python, PHP, Go or Java source was analysed. Check the path (and --ignore)."));
    return 2;
  }
  if (failOn) {
    const threshold = SEVERITY_RANK[failOn];
    const hasBlockingFinding = summary.results.some((r) =>
      r.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold),
    );
    if (hasBlockingFinding) return 1;
  }

  return 0;
}
