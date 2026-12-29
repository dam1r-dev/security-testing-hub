import { Finding, Severity } from "../types";
import { isSensitiveName, isSigningSecretName, normalizeName, redact } from "./detect";

/**
 * Secrets that come from the environment "unless it is missing": `process.env.JWT_SECRET || "dev-secret"`,
 * `os.environ.get("SECRET_KEY", "django-insecure-...")`, `${JWT_SECRET:change-me}` in Spring settings,
 * `${JWT_SECRET:-demo}` in docker-compose. The code looks safe (the value is read from the environment), but a
 * deployment that forgets the variable quietly runs with the value written in the repository, and nothing warns.
 *
 * Placeholders are reported on purpose here: "change-me" is exactly the value such a deployment ends up signing with.
 */

export type FallbackSyntax = "js" | "python" | "php" | "go" | "java" | "spring" | "compose";

interface Pattern {
  re: RegExp;
  /** Capture group with the variable / property name. */
  name: number;
  /** Capture group with the fallback value. */
  value: number;
}

const JS: Pattern[] = [
  // process.env.X || "v", process.env["X"] ?? 'v', import.meta.env.X || `v`
  { re: /(?:process\.env|import\.meta\.env)(?:\.|\[\s*["'])(\w+)(?:["']\s*\])?\s*(?:\|\||\?\?)\s*(["'`])([^"'`\n]*)\2/g, name: 1, value: 3 },
];

const PYTHON: Pattern[] = [
  // os.getenv("X", "v"), os.environ.get("X", default="v")
  { re: /\bos\.(?:getenv|environ\.get)\(\s*["'](\w+)["']\s*,\s*(?:default\s*=\s*)?[rbu]?(["'])([^"'\n]*)\2/g, name: 1, value: 3 },
  // os.getenv("X") or "v"
  { re: /\bos\.(?:getenv|environ\.get)\(\s*["'](\w+)["']\s*\)\s+or\s+[rbu]?(["'])([^"'\n]*)\2/g, name: 1, value: 3 },
  // python-decouple / environs / django-environ: config("X", default="v"), env.str("X", default="v")
  { re: /\b(?:config|env(?:\.str)?)\(\s*["'](\w+)["']\s*,\s*default\s*=\s*[rbu]?(["'])([^"'\n]*)\2/g, name: 1, value: 3 },
];

const PHP: Pattern[] = [
  // env('X', 'v') (Laravel)
  { re: /\benv\(\s*(["'])(\w+)\1\s*,\s*(["'])([^"'\n]*)\3\s*\)/g, name: 2, value: 4 },
  // getenv('X') ?: 'v'
  { re: /\bgetenv\(\s*(["'])(\w+)\1\s*\)\s*\?:\s*(["'])([^"'\n]*)\3/g, name: 2, value: 4 },
  // $_ENV['X'] ?? 'v'
  { re: /\$_(?:ENV|SERVER)\[\s*(["'])(\w+)\1\s*\]\s*\?\?\s*(["'])([^"'\n]*)\3/g, name: 2, value: 4 },
];

const GO: Pattern[] = [
  // getEnv("X", "v"), envOr("X", "v"), GetEnvOrDefault("X", "v") — a helper that returns the fallback when unset
  { re: /\b(?![Ss]et)\w*[Ee]nv\w*\(\s*"(\w+)"\s*,\s*"([^"\n]*)"\s*\)/g, name: 1, value: 2 },
  // cmp.Or(os.Getenv("X"), "v")
  { re: /\bcmp\.Or\(\s*os\.Getenv\(\s*"(\w+)"\s*\)\s*,\s*"([^"\n]*)"/g, name: 1, value: 2 },
];

const JAVA: Pattern[] = [
  // @Value("${app.jwt.secret:v}")
  { re: /@(?:[\w.]+\.)?Value\(\s*"\$\{([\w.-]+):([^}"\n]*)\}"\s*\)/g, name: 1, value: 2 },
  // System.getenv().getOrDefault("X", "v")
  { re: /\bgetenv\(\)\s*\.getOrDefault\(\s*"(\w+)"\s*,\s*"([^"\n]*)"/g, name: 1, value: 2 },
  // Optional.ofNullable(System.getenv("X")).orElse("v")
  { re: /\bgetenv\(\s*"(\w+)"\s*\)\s*\)\s*\.orElse\(\s*"([^"\n]*)"/g, name: 1, value: 2 },
  // System.getProperty("x", "v")
  { re: /\bSystem\.getProperty\(\s*"([\w.-]+)"\s*,\s*"([^"\n]*)"/g, name: 1, value: 2 },
];

// application.properties / application.yml: `app.jwt.secret=${JWT_SECRET:v}` or `secret: ${JWT_SECRET:v}`
const SPRING: Pattern[] = [{ re: /\$\{([\w.-]+):([^}\n]*)\}/g, name: 1, value: 2 }];

// docker-compose: `${JWT_SECRET:-v}` / `${JWT_SECRET-v}`
const COMPOSE: Pattern[] = [{ re: /\$\{([A-Za-z_]\w*):?-([^}\n]*)\}/g, name: 1, value: 2 }];

const PATTERNS: Record<FallbackSyntax, Pattern[]> = { js: JS, python: PYTHON, php: PHP, go: GO, java: JAVA, spring: SPRING, compose: COMPOSE };

const COMMENT_LINE: Record<FallbackSyntax, RegExp> = {
  js: /^\s*(?:\/\/|\/\*|\*)/,
  python: /^\s*#/,
  php: /^\s*(?:\/\/|#|\/\*|\*)/,
  go: /^\s*(?:\/\/|\/\*|\*)/,
  java: /^\s*(?:\/\/|\/\*|\*)/,
  spring: /^\s*[#!]/,
  compose: /^\s*#/,
};

// A name that says the value is a development stand-in (the code around it usually refuses to start in production without
// the real one), or a name that is about secrets without being one.
const NOT_A_SECRET_NAME = /dev[-_]?only|development[-_]?only|local[-_]?only|test|example|sample|dummy|placeholder/i;

export interface EnvFallback {
  /** Offset of the fallback value in the text. */
  start: number;
  end: number;
  name: string;
  value: string;
  severity: Severity;
  confidence: Finding["confidence"];
  message: string;
}

/** The left side of a `${a:b}` default in a Spring file may be a property with its own default: use the innermost name. */
// DJANGO_SECRET_KEY / FLASK_SECRET_KEY sign sessions, Laravel's APP_KEY encrypts its cookies: as good as a signing secret
const SIGNING_ENV_NAME = /(?:^|_)secret_?key$|(?:^|_)app_?key$/;

function kindOf(name: string): "signing" | "credential" | undefined {
  const normalized = normalizeName(name);
  if (isSigningSecretName(normalized) || SIGNING_ENV_NAME.test(normalized)) return "signing";
  if (isSensitiveName(normalized)) return "credential";
  return undefined;
}

/** For a Spring settings line `app.jwt.secret=${X:v}` the key on the left also names the secret. */
function settingKey(text: string, offset: number): string | undefined {
  const lineStart = text.lastIndexOf("\n", offset - 1) + 1;
  return /^\s*([\w.[\]-]+)\s*[=:]/.exec(text.slice(lineStart, offset))?.[1];
}

export function findEnvFallbacks(text: string, syntax: FallbackSyntax): EnvFallback[] {
  const found: EnvFallback[] = [];
  const seen = new Set<number>();
  for (const pattern of PATTERNS[syntax]) {
    const re = new RegExp(pattern.re.source, pattern.re.flags);
    for (let m = re.exec(text); m !== null; m = re.exec(text)) {
      const name = m[pattern.name] ?? "";
      const value = m[pattern.value] ?? "";
      // empty, a nested reference (`${OTHER}`, `$X`) or a template substitution: no secret is written here
      if (value.trim() === "" || /^\s*\$|\$\{/.test(value)) continue;
      // `USE_SECRET = os.environ.get("USE_SECRET", "0") == "1"`: a switch, not a secret
      if (/^(?:true|false|yes|no|on|off|0|1|enabled?|disabled?)$/i.test(value.trim())) continue;
      const lineStart = text.lastIndexOf("\n", m.index - 1) + 1;
      if (COMMENT_LINE[syntax].test(text.slice(lineStart, m.index + 1))) continue;
      if (NOT_A_SECRET_NAME.test(name)) continue;
      let kind = kindOf(name);
      if (!kind && syntax === "spring") {
        const key = settingKey(text, m.index);
        if (key && !NOT_A_SECRET_NAME.test(key)) kind = kindOf(key);
      }
      if (!kind) continue;
      // compose files mostly run local databases: only a signing secret there is worth a finding
      if (syntax === "compose" && kind !== "signing") continue;
      const start = m.index + m[0].lastIndexOf(value);
      if (seen.has(start)) continue;
      seen.add(start);
      found.push({
        start,
        end: start + value.length,
        name,
        value,
        severity: kind === "signing" ? "high" : "medium",
        confidence: syntax === "compose" || kind === "credential" ? "medium" : "high",
        message:
          kind === "signing"
            ? `If ${name} is not set where the app runs, it quietly falls back to a value written in the code (${redact(value)}). ` +
              `Anyone who reads the code can then sign their own tokens or sessions and log in as any user, admins included. ` +
              `Remove the fallback and refuse to start when the variable is missing; set a long random value in production.`
            : `If ${name} is not set, the app falls back to a credential written in the code (${redact(value)}), so a forgotten ` +
              `variable runs production with a value everyone who reads the repository knows. Remove the fallback and refuse to ` +
              `start when the variable is missing.`,
      });
    }
  }
  return found.sort((a, b) => a.start - b.start);
}

/** The same fallbacks as findings, with 1-based positions. Lines that already carry a hardcoded-secret finding are skipped. */
export function envFallbackFindings(text: string, filePath: string, syntax: FallbackSyntax, existing: Finding[] = []): Finding[] {
  const taken = new Set(existing.filter((f) => f.ruleId === "hardcoded-secret").map((f) => f.location.startLine));
  const findings: Finding[] = [];
  for (const fallback of findEnvFallbacks(text, syntax)) {
    const before = text.slice(0, fallback.start);
    const line = before.split("\n").length;
    if (taken.has(line)) continue;
    const column = fallback.start - before.lastIndexOf("\n");
    const lineEnd = text.indexOf("\n", fallback.start);
    const lineText = text.slice(fallback.start - column + 1, lineEnd === -1 ? text.length : lineEnd).replace(/\r$/, "");
    findings.push({
      ruleId: "hardcoded-secret",
      severity: fallback.severity,
      confidence: fallback.confidence,
      message: fallback.message,
      location: { file: filePath, startLine: line, startColumn: column, endLine: line, endColumn: column + fallback.value.length },
      sourceSnippet: redact(fallback.value),
      sinkSnippet: lineText.split(fallback.value).join("<redacted>").trim().slice(0, 160),
    });
  }
  return findings;
}
