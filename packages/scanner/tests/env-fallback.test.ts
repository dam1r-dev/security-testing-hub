import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { scanPath } from "../src";
import { findEnvFallbacks } from "../src/secrets/fallback";

jest.setTimeout(60_000);

function project(files: Record<string, string[]>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hub-fallback-"));
  for (const [name, lines] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), lines.join("\n") + "\n");
  }
  return dir;
}

function hits(dir: string, rule?: string): Array<{ rule: string; file: string; line: number; severity: string }> {
  return scanPath(dir, { config: false }).results.flatMap((r) =>
    r.findings.filter((f) => !rule || f.ruleId === rule).map((f) => ({ rule: f.ruleId, file: path.basename(r.file), line: f.location.startLine, severity: f.severity })),
  );
}

describe("secrets with a fallback written in the code", () => {
  it("reports the fallback of a signing secret in every language and settings file", () => {
    const dir = project({
      "src/auth.js": ["const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';", "module.exports = SECRET;"],
      "src/session.ts": ["export const opts = { secret: process.env['SESSION_SECRET'] ?? \"keyboard cat\" };"],
      "app/settings.py": ["import os", 'SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "django-insecure-abc123")'],
      "config/app.php": ["<?php", "return ['key' => env('APP_KEY', 'base64:notreallyrandom')];"],
      "main.go": ["package main", "var secret = getEnv(\"JWT_SECRET\", \"supersecret\")"],
      "src/main/java/Cfg.java": ["class Cfg {", '  @Value("${app.jwt.secret:change-me}") String s;', "}"],
      "src/main/resources/application.properties": ["app.jwt.secret=${JWT_SECRET:dev-only-default-0123456789}"],
      "docker-compose.yml": ["services:", "  app:", "    environment:", "      JWT_SECRET: ${JWT_SECRET:-local-demo-secret}"],
    });
    const found = hits(dir, "hardcoded-secret");
    expect(found).toEqual(
      expect.arrayContaining([
        { rule: "hardcoded-secret", file: "auth.js", line: 1, severity: "high" },
        { rule: "hardcoded-secret", file: "session.ts", line: 1, severity: "high" },
        { rule: "hardcoded-secret", file: "settings.py", line: 2, severity: "high" },
        { rule: "hardcoded-secret", file: "app.php", line: 2, severity: "high" },
        { rule: "hardcoded-secret", file: "main.go", line: 2, severity: "high" },
        { rule: "hardcoded-secret", file: "Cfg.java", line: 2, severity: "high" },
        { rule: "hardcoded-secret", file: "application.properties", line: 1, severity: "high" },
        { rule: "hardcoded-secret", file: "docker-compose.yml", line: 4, severity: "high" },
      ]),
    );
    // one finding per line, even where the name-based check would also have spoken
    expect(new Set(found.map((f) => `${f.file}:${f.line}`)).size).toBe(found.length);
  });

  it("reports other credentials with a fallback at medium", () => {
    const dir = project({ "db.py": ["import os", 'PASSWORD = os.getenv("DB_PASSWORD") or "postgres"'] });
    expect(hits(dir, "hardcoded-secret")).toEqual([{ rule: "hardcoded-secret", file: "db.py", line: 2, severity: "medium" }]);
  });

  it("never prints the fallback value", () => {
    const dir = project({ "a.js": ["const s = process.env.JWT_SECRET || 'qwerty-very-secret-value';"] });
    const finding = scanPath(dir, { config: false }).results.flatMap((r) => r.findings)[0];
    expect(JSON.stringify(finding)).not.toContain("qwerty-very-secret-value");
  });

  it("stays quiet where no secret is written", () => {
    const dir = project({
      "a.js": [
        "const port = process.env.PORT || '3000';",
        "const url = process.env.API_URL || 'http://localhost:4000';",
        "const s = process.env.JWT_SECRET || '';",
        "const t = process.env.JWT_SECRET || `${prefix}-x`;",
        "// const old = process.env.JWT_SECRET || 'commented-out';",
        "const d = process.env.DEV_ONLY_JWT_SECRET || 'dev';",
        "const useSecret = (process.env.USE_SECRET ?? '0') === '1';",
      ],
      "main.go": ["package main", 'import "os"', 'func init() { os.Setenv("JWT_SECRET", "x-for-the-test-run") }'],
      "src/main/resources/application.properties": ["app.jwt.secret=${JWT_SECRET}", "server.port=${PORT:8080}", "# app.jwt.secret=${JWT_SECRET:old}"],
      "docker-compose.yml": ["services:", "  db:", "    environment:", "      POSTGRES_PASSWORD: ${DB_PASSWORD:-postgres}"],
      "docker-compose.dev.yml": ["services:", "  app:", "    environment:", "      JWT_SECRET: ${JWT_SECRET:-dev}"],
    });
    expect(hits(dir, "hardcoded-secret")).toEqual([]);
  });

  it("finds the value's exact position", () => {
    const text = "x = 1\nconst s = process.env.JWT_SECRET || \"abc-def\";\n";
    const [found] = findEnvFallbacks(text, "js");
    expect(text.slice(found?.start, found?.end)).toBe("abc-def");
    expect(found?.name).toBe("JWT_SECRET");
  });
});

describe("Spring csrf on a bearer-token API", () => {
  const config = (...chain: string[]): string[] => [
    "import org.springframework.context.annotation.*;",
    "import org.springframework.security.config.annotation.web.builders.HttpSecurity;",
    "import org.springframework.security.config.http.SessionCreationPolicy;",
    "@Configuration",
    "public class SecurityConfig {",
    "  @Bean",
    "  SecurityFilterChain chain(HttpSecurity http) throws Exception {",
    "    http",
    ...chain.map((c) => `      ${c}`),
    "    ;",
    "    return http.build();",
    "  }",
    "}",
  ];

  it("is not reported for a stateless resource server", () => {
    const dir = project({
      "SecurityConfig.java": config(
        ".csrf(csrf -> csrf.disable())",
        ".sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))",
        ".formLogin(f -> f.disable())",
        ".oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))",
      ),
    });
    expect(hits(dir, "csrf")).toEqual([]);
  });

  it("is not reported for a stateless API with its own JWT filter", () => {
    const dir = project({
      "SecurityConfig.java": config(
        ".csrf(AbstractHttpConfigurer::disable)",
        ".sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))",
        ".addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)",
      ),
    });
    expect(hits(dir, "csrf")).toEqual([]);
  });

  it("is still reported when the browser logs in with a cookie or basic auth", () => {
    const basic = project({
      "SecurityConfig.java": config(
        ".csrf(csrf -> csrf.disable())",
        ".sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))",
        ".httpBasic(Customizer.withDefaults())",
        ".oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))",
      ),
    });
    expect(hits(basic, "csrf")).toHaveLength(1);
    const cookie = project({
      "SecurityConfig.java": config(
        ".csrf(csrf -> csrf.disable())",
        ".sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))",
        ".oauth2ResourceServer(o -> o.bearerTokenResolver(new CookieBearerTokenResolver()))",
      ),
    });
    expect(hits(cookie, "csrf")).toHaveLength(1);
    const session = project({ "SecurityConfig.java": config(".csrf(csrf -> csrf.disable())", ".formLogin(Customizer.withDefaults())") });
    expect(hits(session, "csrf")).toHaveLength(1);
  });
});
