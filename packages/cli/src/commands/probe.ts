import chalk from "chalk";
import { Finding, Severity, VulnerabilityType, findKnownSecrets, redact } from "security-hub-scanner";

/*
 * `security-hub probe <url> --i-own-this`: looks at a DEPLOYED site from the outside, the way a stranger would, for the
 * holes vibe-coded apps leave that no source scan can prove:
 *  - keys shipped in the JavaScript bundles (a Supabase service_role key, OpenAI / Stripe / GitHub keys);
 *  - Supabase tables the public anon key can read (row-level security off or `using (true)`): the REST API lists the
 *    tables, each is asked for ONE row, and only the column names are reported, never a value;
 *  - an open Firebase Realtime Database or Storage bucket;
 *  - .env / .git / source maps served to anyone;
 *  - CORS that lets any site read responses with the visitor's cookies; missing security headers and cookie flags.
 *
 * Rules of engagement, because this talks to a live site:
 *  - it refuses to run without --i-own-this: probe only what you own or are allowed to test;
 *  - GET requests only (plus an OPTIONS-free CORS check on a GET), at most MAX_REQUESTS in all, a few at a time, no guessing
 *    of passwords, ids or paths beyond the short fixed list below, nothing written anywhere;
 *  - data read from a database is never printed or stored: only table and column names and "at least one row".
 */

export const MAX_REQUESTS = 80;
const TIMEOUT_MS = 10_000;
const MAX_BODY = 5 * 1024 * 1024;
const MAX_BUNDLES = 30;
const USER_AGENT = "security-hub-probe (+https://github.com/dam1r-dev/security-testing-hub; run by the site owner)";

export interface ProbeResponse {
  status: number;
  headers: Record<string, string>;
  /** Several Set-Cookie headers, one per entry. */
  cookies: string[];
  body: string;
  url: string;
}

export type ProbeFetch = (url: string, init?: { headers?: Record<string, string> }) => Promise<ProbeResponse>;

export const defaultFetch: ProbeFetch = async (url, init) => {
  const res = await fetch(url, { headers: { "user-agent": USER_AGENT, ...(init?.headers ?? {}) }, redirect: "follow", signal: AbortSignal.timeout(TIMEOUT_MS) });
  const headers: Record<string, string> = {};
  res.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });
  const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const cookies = typeof getSetCookie === "function" ? getSetCookie.call(res.headers) : headers["set-cookie"] ? [headers["set-cookie"]] : [];
  let body = "";
  if (res.body) {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      chunks.push(value);
      size += value.length;
      if (size > MAX_BODY) {
        await reader.cancel();
        break;
      }
    }
    body = Buffer.concat(chunks).toString("utf8");
  }
  return { status: res.status, headers, cookies, body, url: res.url || url };
};

interface Context {
  fetch: ProbeFetch;
  requests: number;
  findings: Finding[];
  notes: string[];
  origin: string;
}

async function get(ctx: Context, url: string, headers?: Record<string, string>): Promise<ProbeResponse | undefined> {
  if (ctx.requests >= MAX_REQUESTS) return undefined;
  ctx.requests++;
  try {
    return await ctx.fetch(url, { headers });
  } catch {
    return undefined;
  }
}

function add(ctx: Context, rule: VulnerabilityType, severity: Severity, confidence: Finding["confidence"], where: string, message: string, evidence: string): void {
  ctx.findings.push({
    ruleId: rule,
    severity,
    confidence,
    message,
    location: { file: where, startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 },
    sourceSnippet: evidence,
    sinkSnippet: evidence,
  });
}

// ---- Page: headers, cookies, CORS ---------------------------------------------------------------------------------

function checkHeaders(ctx: Context, page: ProbeResponse): void {
  const h = page.headers;
  const missing: string[] = [];
  if (!h["content-security-policy"]) missing.push("Content-Security-Policy");
  if (page.url.startsWith("https:") && !h["strict-transport-security"]) missing.push("Strict-Transport-Security");
  if (!/nosniff/i.test(h["x-content-type-options"] ?? "")) missing.push("X-Content-Type-Options: nosniff");
  if (!h["x-frame-options"] && !/frame-ancestors/i.test(h["content-security-policy"] ?? "")) missing.push("X-Frame-Options (or CSP frame-ancestors)");
  if (missing.length > 0) {
    add(ctx, "missing-security-headers", "low", "high", page.url, `The page is served without ${missing.join(", ")}. These headers are the browser's second line of defence against XSS, clickjacking and downgrade attacks. Set them once in your host's config (vercel.json headers, next.config.js headers(), netlify _headers) or middleware.`, missing.join(", "));
  }
  for (const cookie of page.cookies) {
    const name = cookie.split("=")[0]?.trim() ?? "cookie";
    const flags = cookie.toLowerCase();
    const lacks = [!/;\s*secure/.test(flags) && page.url.startsWith("https:") ? "Secure" : "", !/;\s*httponly/.test(flags) ? "HttpOnly" : "", !/;\s*samesite=/.test(flags) ? "SameSite" : ""].filter(Boolean);
    if (lacks.length === 0 || !/sess|auth|token|sid|jwt|login/i.test(name)) continue;
    add(ctx, "insecure-cookie", "medium", "medium", page.url, `The session cookie "${name}" is set without ${lacks.join(", ")}: without HttpOnly any XSS can steal it, without Secure it travels over plain http, without SameSite other sites can send it along (CSRF).`, `Set-Cookie: ${name}=…`);
  }
}

async function checkCors(ctx: Context, url: string, where: string): Promise<void> {
  const evil = "https://probe-origin.invalid";
  const res = await get(ctx, url, { origin: evil });
  if (!res) return;
  const allow = res.headers["access-control-allow-origin"];
  const credentials = /true/i.test(res.headers["access-control-allow-credentials"] ?? "");
  if (allow === evil && credentials) {
    add(ctx, "insecure-cors", "high", "high", where, `${url} echoes any Origin back in Access-Control-Allow-Origin and allows credentials: any website the visitor opens can read this response with their cookies (their data, their session). Allow only your own origins.`, `Origin: ${evil} -> Access-Control-Allow-Origin: ${evil}, Allow-Credentials: true`);
  }
}

// ---- Bundles: keys, Supabase / Firebase settings, source maps ---------------------------------------------------------

const SCRIPT_SRC = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
const MODULE_PRELOAD = /<link\b[^>]*\brel\s*=\s*["'](?:modulepreload|preload)["'][^>]*\bhref\s*=\s*["']([^"']+\.m?js[^"']*)["']/gi;
const SUPABASE_URL = /https:\/\/([a-z0-9]{20})\.supabase\.co\b/g;
const JWT = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const FIREBASE_DB = /https:\/\/[a-z0-9-]+(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)/g;
const FIREBASE_BUCKET = /storageBucket["']?\s*:\s*["']([a-z0-9.-]+\.(?:appspot\.com|firebasestorage\.app))["']/g;

function jwtRole(token: string): string | undefined {
  try {
    const payload = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8")) as { role?: string };
    return payload.role;
  } catch {
    return undefined;
  }
}

function sameSite(base: string, candidate: string): string | undefined {
  try {
    const url = new URL(candidate, base);
    return url.origin === new URL(base).origin ? url.toString() : undefined;
  } catch {
    return undefined;
  }
}

interface BundleFacts {
  supabase: Map<string, string>; // project url -> anon key
  firebaseDatabases: Set<string>;
  firebaseBuckets: Set<string>;
  bundles: string[];
}

async function readBundles(ctx: Context, page: ProbeResponse): Promise<BundleFacts> {
  const facts: BundleFacts = { supabase: new Map(), firebaseDatabases: new Set(), firebaseBuckets: new Set(), bundles: [] };
  const sources = new Set<string>();
  for (const re of [SCRIPT_SRC, MODULE_PRELOAD]) for (const m of page.body.matchAll(re)) {
    const url = sameSite(page.url, m[1] as string);
    if (url) sources.add(url);
  }
  const texts: Array<{ url: string; text: string }> = [{ url: page.url, text: page.body }];
  for (const url of [...sources].slice(0, MAX_BUNDLES)) {
    const res = await get(ctx, url);
    if (res && res.status === 200) {
      texts.push({ url, text: res.body });
      facts.bundles.push(url);
    }
  }
  const reported = new Set<string>();
  for (const { url, text } of texts) {
    for (const match of findKnownSecrets(text)) {
      const role = match.secret.id === "supabase-service-role" ? "service_role" : undefined;
      if (reported.has(match.text)) continue;
      reported.add(match.text);
      if (match.secret.severity === "low") continue;
      add(
        ctx,
        "hardcoded-secret",
        role ? "critical" : match.secret.severity,
        "high",
        url,
        `The ${match.secret.label} is in JavaScript that every visitor downloads (${redact(match.text)}). Anyone can copy it from the browser's network tab. ` +
          "Rotate it now, move the call that needs it to your server (an API route / server action / edge function), and keep the key in a server-only environment variable.",
        redact(match.text),
      );
    }
    const projects = [...text.matchAll(SUPABASE_URL)].map((m) => m[0]);
    if (projects.length > 0) {
      const anon = [...text.matchAll(JWT)].map((m) => m[0]).find((t) => jwtRole(t) === "anon");
      if (anon) for (const p of projects) if (!facts.supabase.has(p)) facts.supabase.set(p, anon);
    }
    for (const m of text.matchAll(FIREBASE_DB)) facts.firebaseDatabases.add(m[0]);
    for (const m of text.matchAll(FIREBASE_BUCKET)) facts.firebaseBuckets.add(m[1] as string);
  }
  // Source maps: the original source code, comments and all.
  for (const url of facts.bundles.slice(0, 5)) {
    const res = await get(ctx, `${url.split("?")[0]}.map`);
    if (res && res.status === 200 && /"sources"\s*:/.test(res.body.slice(0, 20000)) && /"mappings"\s*:/.test(res.body)) {
      add(ctx, "sensitive-data-exposure", "medium", "high", `${url}.map`, "Source maps are published: anyone can read your original source code (and its comments, internal URLs, admin routes) from them. Turn them off for production (productionBrowserSourceMaps: false in Next.js, build.sourcemap: false in Vite) or upload them to your error tracker only.", "source map served");
      break;
    }
  }
  return facts;
}

// ---- Supabase and Firebase: what the public key can read --------------------------------------------------------------

const SENSITIVE_COLUMN = /e-?mail|phone|password|passwd|token|secret|address|birth|ssn|passport|iban|card|salary|ip_?addr|lat(?:itude)?$|lng|longitude|user_?id|owner/i;

async function checkSupabase(ctx: Context, project: string, anon: string): Promise<void> {
  const headers = { apikey: anon, authorization: `Bearer ${anon}`, accept: "application/openapi+json" };
  const root = await get(ctx, `${project}/rest/v1/`, headers);
  if (!root || root.status !== 200) {
    ctx.notes.push(`Supabase ${project}: the table list is not public (${root ? `HTTP ${root.status}` : "no answer"}), so tables were not checked one by one.`);
    return;
  }
  let tables: string[] = [];
  try {
    const spec = JSON.parse(root.body) as { paths?: Record<string, unknown>; definitions?: Record<string, unknown> };
    tables = Object.keys(spec.paths ?? {}).map((p) => p.replace(/^\//, "")).filter((p) => p && !p.startsWith("rpc/"));
  } catch {
    return;
  }
  const open: Array<{ table: string; columns: string[] }> = [];
  for (const table of tables.slice(0, 25)) {
    const res = await get(ctx, `${project}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`, { apikey: anon, authorization: `Bearer ${anon}` });
    if (!res || res.status !== 200) continue;
    try {
      const rows = JSON.parse(res.body) as unknown[];
      if (Array.isArray(rows) && rows.length > 0 && rows[0] && typeof rows[0] === "object") open.push({ table, columns: Object.keys(rows[0] as object) });
    } catch {
      // not JSON
    }
  }
  for (const { table, columns } of open) {
    const sensitive = columns.filter((c) => SENSITIVE_COLUMN.test(c));
    add(
      ctx,
      "supabase-rls",
      sensitive.length > 0 ? "critical" : "high",
      "high",
      `${project}/rest/v1/${table}`,
      `Anyone with the public anon key from your site can read the table "${table}" (row-level security is off, or a policy allows everyone). ` +
        (sensitive.length > 0 ? `It has columns like ${sensitive.slice(0, 5).join(", ")}. ` : "") +
        "Enable RLS (alter table ... enable row level security) and add policies that check auth.uid(); if the data is meant to be public, expose only the columns that are (a view).",
      `table ${table}: at least 1 row readable; columns ${columns.slice(0, 12).join(", ")}`,
    );
  }
  if (tables.length > 0 && open.length === 0) ctx.notes.push(`Supabase ${project}: ${Math.min(tables.length, 25)} table(s) checked, none readable with the anon key.`);
}

async function checkFirebase(ctx: Context, facts: BundleFacts): Promise<void> {
  for (const db of facts.firebaseDatabases) {
    const res = await get(ctx, `${db}/.json?shallow=true`);
    if (res && res.status === 200 && res.body.trim() !== "null") {
      const keys = (() => {
        try {
          return Object.keys(JSON.parse(res.body) as object);
        } catch {
          return [];
        }
      })();
      add(ctx, "firebase-rules", "critical", "high", db, `The Realtime Database answers anyone, without signing in: its rules allow public reads. Top-level keys: ${keys.slice(0, 10).join(", ") || "(data)"}. Set ".read" to "auth != null" (or narrower) in the database rules.`, `GET ${db}/.json -> 200`);
    }
  }
  for (const bucket of facts.firebaseBuckets) {
    const res = await get(ctx, `https://firebasestorage.googleapis.com/v0/b/${bucket}/o?maxResults=1`);
    if (res && res.status === 200 && /"items"\s*:\s*\[\s*\{/.test(res.body)) {
      add(ctx, "firebase-rules", "high", "high", bucket, "Anyone can list the files in the Storage bucket without signing in (storage rules allow public list/read). Require request.auth in storage.rules, and keep public files under a separate path.", `list ${bucket} -> files`);
    }
  }
}

// ---- Files that must never be served -------------------------------------------------------------------------------

const EXPOSED = [
  { path: "/.env", check: (b: string) => /^\s*[A-Z][A-Z0-9_]*\s*=/m.test(b) && !/<html|<!doctype/i.test(b), what: "the .env file (passwords, API keys)" },
  { path: "/.env.local", check: (b: string) => /^\s*[A-Z][A-Z0-9_]*\s*=/m.test(b) && !/<html|<!doctype/i.test(b), what: "the .env.local file" },
  { path: "/.env.production", check: (b: string) => /^\s*[A-Z][A-Z0-9_]*\s*=/m.test(b) && !/<html|<!doctype/i.test(b), what: "the .env.production file" },
  { path: "/.git/HEAD", check: (b: string) => /^ref: refs\//.test(b.trim()), what: "the .git folder (the whole history, deleted secrets included, can be downloaded)" },
  { path: "/.git/config", check: (b: string) => /\[core\]/.test(b), what: "the .git folder" },
  { path: "/.DS_Store", check: (b: string) => b.startsWith("\u0000\u0000\u0000\u0001Bud1"), what: "a .DS_Store file (it lists the folder's files)" },
];

async function checkExposed(ctx: Context): Promise<void> {
  const reported = new Set<string>();
  for (const e of EXPOSED) {
    const url = `${ctx.origin}${e.path}`;
    const res = await get(ctx, url);
    if (!res || res.status !== 200 || !e.check(res.body) || reported.has(e.what)) continue;
    reported.add(e.what);
    const secrets = e.path.startsWith("/.env") ? findKnownSecrets(res.body).length : 0;
    add(
      ctx,
      "exposed-files",
      e.path.startsWith("/.env") || e.path.startsWith("/.git") ? "critical" : "medium",
      "high",
      url,
      `${url} serves ${e.what} to anyone.${secrets > 0 ? ` It contains ${secrets} recognisable key(s).` : ""} Remove it from the deployed files (it must not be in the public folder or the build output), block dot-files in the server config, and rotate every secret it held.`,
      `GET ${e.path} -> 200`,
    );
  }
}

// ---- Entry point ------------------------------------------------------------------------------------------------------

export interface ProbeReport {
  target: string;
  findings: Finding[];
  notes: string[];
  requests: number;
}

export async function probe(target: string, fetcher: ProbeFetch = defaultFetch): Promise<ProbeReport> {
  const url = new URL(target);
  const ctx: Context = { fetch: fetcher, requests: 0, findings: [], notes: [], origin: url.origin };
  const page = await get(ctx, url.toString());
  if (!page) throw new Error(`${target} did not answer.`);
  if (page.status >= 400) ctx.notes.push(`${target} answered HTTP ${page.status}; the checks below may be incomplete.`);
  checkHeaders(ctx, page);
  const facts = await readBundles(ctx, page);
  for (const [project, anon] of facts.supabase) await checkSupabase(ctx, project, anon);
  await checkFirebase(ctx, facts);
  await checkExposed(ctx);
  await checkCors(ctx, url.toString(), url.toString());
  if (ctx.requests >= MAX_REQUESTS) ctx.notes.push(`Stopped at ${MAX_REQUESTS} requests: some checks were not run.`);
  const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  ctx.findings.sort((a, b) => rank[a.severity] - rank[b.severity]);
  return { target: url.toString(), findings: ctx.findings, notes: ctx.notes, requests: ctx.requests };
}

const COLOR: Record<Severity, (t: string) => string> = { critical: chalk.bgRed.white.bold, high: chalk.red.bold, medium: chalk.yellow, low: chalk.gray };

export async function runProbe(target: string, options: { iOwnThis?: boolean; format?: string; fetch?: ProbeFetch } = {}): Promise<number> {
  let url: URL;
  try {
    url = new URL(target);
  } catch {
    console.error(chalk.red(`Not a URL: ${target} (write it with https://)`));
    return 2;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    console.error(chalk.red("Only http:// and https:// sites can be probed."));
    return 2;
  }
  if (!options.iOwnThis) {
    console.error(
      chalk.yellow(
        "probe sends real requests to a live site and reads what its public keys allow. Run it only on sites you own or have written permission to test, and add --i-own-this to confirm.",
      ),
    );
    return 2;
  }
  let report: ProbeReport;
  try {
    report = await probe(url.toString(), options.fetch);
  } catch (err) {
    console.error(chalk.red(err instanceof Error ? err.message : String(err)));
    return 2;
  }
  if (options.format === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else {
    for (const f of report.findings) {
      console.log(`${COLOR[f.severity](` ${f.severity.toUpperCase()} `)} ${chalk.bold(f.ruleId)}  ${chalk.dim(f.location.file)}\n  ${f.message}\n  ${chalk.dim(f.sinkSnippet ?? "")}\n`);
    }
    for (const note of report.notes) console.log(chalk.dim(`·  ${note}`));
    console.log(chalk.bold(`\n${report.target}: ${report.findings.length} finding(s), ${report.requests} request(s), GET only.`));
  }
  return report.findings.some((f) => f.severity === "critical" || f.severity === "high") ? 1 : 0;
}
