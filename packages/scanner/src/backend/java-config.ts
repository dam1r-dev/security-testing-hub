import { envFallbackFindings } from "../secrets/fallback";
import { Finding, Severity, VulnerabilityType } from "../types";

/** Spring Boot settings (application.properties / application.yml) that expose the database console or error details. */
export const SPRING_CONFIG_FILE = /^(?:application|bootstrap)(?:-(?:prod|production))?\.(?:properties|ya?ml)$/i;

const CHECKS: Array<{ pattern: RegExp; rule: VulnerabilityType; severity: Severity; message: string }> = [
  {
    pattern: /^\s*(?:server\.error\.)?include-stacktrace\s*[=:]\s*["']?always\b/i,
    rule: "debug-mode",
    severity: "medium",
    message: "Error responses include the full stack trace, which shows anyone the classes, libraries and queries behind the app. Set server.error.include-stacktrace=never.",
  },
  {
    pattern: /^\s*(?:spring\.h2\.console\.settings\.)?web-allow-others\s*[=:]\s*["']?true\b/i,
    rule: "debug-endpoint",
    severity: "high",
    message: "The H2 database console accepts connections from other computers: whoever reaches it can read and change the whole database. Remove this setting and disable the console outside your own machine.",
  },
];

export function analyzeSpringConfig(text: string, file: string): Finding[] {
  const findings: Finding[] = [];
  text.split("\n").forEach((line, index) => {
    for (const check of CHECKS) {
      if (!check.pattern.test(line)) continue;
      findings.push({
        ruleId: check.rule,
        severity: check.severity,
        confidence: "medium",
        message: check.message,
        location: { file, startLine: index + 1, startColumn: 1, endLine: index + 1, endColumn: line.trimEnd().length + 1 },
        sourceSnippet: "(setting)",
        sinkSnippet: line.trim().slice(0, 160),
      });
    }
  });
  // app.jwt.secret=${JWT_SECRET:dev-secret}: a deployment without the variable signs with the value written here
  findings.push(...envFallbackFindings(text, file, "spring"));
  return findings;
}
