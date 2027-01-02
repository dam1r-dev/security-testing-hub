import { ProbeFetch, probe, runProbe } from "../src/commands/probe";

// A fake internet: a vibe-coded site on Vercel with a Supabase project, served from memory.
function site(routes: Record<string, { status?: number; body: string; headers?: Record<string, string>; cookies?: string[] }>): { fetch: ProbeFetch; asked: string[] } {
  const asked: string[] = [];
  const fetch: ProbeFetch = async (url, init) => {
    asked.push(url);
    const route = routes[url.split("?")[0] as string] ?? routes[url];
    const headers = { ...(route?.headers ?? {}) };
    if (init?.headers?.origin && route?.headers?.["x-reflect-origin"]) {
      headers["access-control-allow-origin"] = init.headers.origin;
      headers["access-control-allow-credentials"] = "true";
    }
    return route ? { status: route.status ?? 200, headers, cookies: route.cookies ?? [], body: route.body, url } : { status: 404, headers: {}, cookies: [], body: "<!doctype html><html>not found</html>", url };
  };
  return { fetch, asked };
}

const b64 = (o: object): string => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (role: string): string => ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", b64({ iss: "supabase", ref: "abcdefghijklmnopqrst", role, exp: 2000000000 }), "c2lnbmF0dXJlc2lnbmF0dXJlc2lnbg"].join(".");
const SUPA = "https://abcdefghijklmnopqrst.supabase.co";
const openAiKey = ["sk", "proj", "Zq8XvN2rL5tKw9YbH3mJc7PdF1sGa4Ue6Ri0Ox"].join("-");

describe("probe", () => {
  it("finds keys in bundles, readable Supabase tables, exposed files, source maps, CORS and headers, and never prints row values", async () => {
    const { fetch, asked } = site({
      "https://app.example.com/": {
        body: '<!doctype html><html><script src="/_next/static/chunks/main.js"></script><script src="https://cdn.other.com/x.js"></script></html>',
        headers: { "x-reflect-origin": "1" },
        cookies: ["session=abc; Path=/"],
      },
      "https://app.example.com/_next/static/chunks/main.js": { body: `const s=createClient("${SUPA}","${jwt("anon")}");const k="${openAiKey}";` },
      "https://app.example.com/_next/static/chunks/main.js.map": { body: '{"version":3,"sources":["app.tsx"],"mappings":"AAAA"}' },
      "https://app.example.com/.env": { body: "DATABASE_URL=postgres://x\nOPENAI_API_KEY=abc\n" },
      [`${SUPA}/rest/v1/`]: { body: JSON.stringify({ paths: { "/": {}, "/profiles": {}, "/posts": {}, "/rpc/do_thing": {} } }) },
      [`${SUPA}/rest/v1/profiles`]: { body: JSON.stringify([{ id: 1, email: "secret-person@example.com", full_name: "Secret Person" }]) },
      [`${SUPA}/rest/v1/posts`]: { body: "[]" },
    });
    const report = await probe("https://app.example.com/", fetch);
    const found = report.findings.map((f) => `${f.severity}:${f.ruleId}`);
    expect(found).toEqual(
      expect.arrayContaining(["critical:supabase-rls", "critical:hardcoded-secret", "critical:exposed-files", "high:insecure-cors", "medium:sensitive-data-exposure", "medium:insecure-cookie", "low:missing-security-headers"]),
    );
    const text = JSON.stringify(report);
    expect(text).not.toContain("secret-person@example.com");
    expect(text).not.toContain("Secret Person");
    expect(text).not.toContain(openAiKey);
    expect(report.findings.find((f) => f.ruleId === "supabase-rls")?.sinkSnippet).toContain("columns id, email, full_name");
    expect(asked.some((u) => u.includes("cdn.other.com"))).toBe(false); // other sites' scripts are not fetched
    expect(asked.some((u) => u.includes("rpc/"))).toBe(false); // functions are never called
    expect(report.requests).toBeLessThanOrEqual(80);
  });

  it("reports nothing on a well-configured site and does not mistake an SPA fallback for a .env file", async () => {
    const page = '<!doctype html><html><script src="/app.js"></script></html>';
    const { fetch } = site({
      "https://ok.example.com/": {
        body: page,
        headers: { "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "strict-transport-security": "max-age=63072000", "x-content-type-options": "nosniff" },
        cookies: ["session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
      },
      "https://ok.example.com/app.js": { body: `createClient("${SUPA}","${jwt("anon")}")` },
      "https://ok.example.com/.env": { body: page }, // SPA: every path returns index.html
      [`${SUPA}/rest/v1/`]: { status: 401, body: "{}" },
    });
    const report = await probe("https://ok.example.com/", fetch);
    expect(report.findings).toEqual([]);
    expect(report.notes.join(" ")).toContain("table list is not public");
  });

  it("refuses to run without --i-own-this and rejects non-web URLs", async () => {
    const error = jest.spyOn(console, "error").mockImplementation(() => undefined);
    const { fetch, asked } = site({});
    expect(await runProbe("https://app.example.com", { fetch })).toBe(2);
    expect(await runProbe("file:///etc/passwd", { iOwnThis: true, fetch })).toBe(2);
    expect(asked).toEqual([]);
    error.mockRestore();
  });
});
