# Security Testing Hub

[![CI](https://github.com/dam1r-dev/security-testing-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/dam1r-dev/security-testing-hub/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An open-source static analysis (SAST) scanner built for **"vibe coders"** —
people shipping web apps fast with AI coding assistants, who don't
always have time to review every line an LLM generates for injection bugs.
Point it at a **JavaScript / TypeScript** (Express, Next.js, SvelteKit, Remix,
Nuxt, Hono, tRPC), **Python** (Flask, FastAPI, Django), **PHP** (plain
scripts, Laravel, Slim), **Go** (net/http, gin, echo, fiber, chi) or **Java** (Spring MVC and Security, Servlets, JAX-RS, Micronaut, Spark, Javalin) project; it parses the real AST (via
[Tree-sitter](https://tree-sitter.github.io/tree-sitter/)) and flags untrusted
input flowing into dangerous sinks, plus the access-control, secret and
database-rule mistakes that need no data flow.

A clean report only means something for the code that was read, so every
report lists what it did **not** cover (files in other languages, skipped
bundles and libraries, files that did not parse), and a scan that analysed
nothing is shown as "not rated" instead of 100/100.

<p align="center"><img src="docs/demo.svg" alt="A terminal: security-hub scan finds SQL injection, command injection and a hard-coded secret in a deliberately broken app, score 0 of 100, with Armo the armadillo alarmed" width="860"></p>

> 🇷🇺 Русская документация: [docs/README.ru.md](docs/README.ru.md) ·
> 🇰🇿 Қазақша: [attack playbook](docs/attack-playbook.kk.md)

## Why this exists

AI pair-programmers are great at shipping features and often silently
reproduce the same handful of injection bugs (string-built SQL, unescaped
response bodies, `exec()` with interpolated input) because that's what's
common in training data. This tool is a fast, local pre-commit/CI check
tuned for exactly the patterns that show up in "vibe-coded" web apps.

## Inside your AI agent (MCP)

`npx security-hub agent-setup --write` connects the scanner to Claude Code, Cursor and VS Code as an MCP server, adds
instructions to `AGENTS.md`, and installs a Claude Code hook that stops the agent from finishing while a high or critical
finding is left in the files it changed. The agent then scans, fixes and scans again on its own. See [docs/mcp.md](docs/mcp.md).

## Check the deployed site

`npx security-hub probe https://my-app.vercel.app --i-own-this` looks at the running site as a stranger would: keys in the
JavaScript bundles, Supabase tables the public key can read, open Firebase data, exposed `.env` / `.git` / source maps, CORS and
headers. GET requests only, nothing printed from your database. See [docs/probe.md](docs/probe.md).

## What it detects (45 rules)

| Vulnerability | CWE | Analyzer |
|---|---|---|
| SQL Injection | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | `db.query`/`execute`/`knex.raw` taint tracking |
| Cross-Site Scripting (reflected) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | `res.send`/`write`/`end` and `res.render` into a raw template print (EJS `<%-`, Pug `!{}`, Handlebars `{{{ }}}`), engines with autoescape off |
| OS Command Injection | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | `child_process.exec`/`execSync` taint tracking |
| Path Traversal | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | `fs.*` taint tracking |
| Server-Side Request Forgery (SSRF) | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | `fetch`/`axios`/`http(s)`/`request`/`got` taint tracking |
| CSRF | [CWE-352](https://cwe.mitre.org/data/definitions/352.html) | route heuristic (no token check found) |
| IDOR | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | route heuristic (id-like param, no ownership check) |
| Broken Access Control | [OWASP A01:2021](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) | route heuristic (admin-looking path, no auth check) |
| Sensitive data in the response (Java) | [CWE-201](https://cwe.mitre.org/data/definitions/201.html) | a Spring controller returns an entity with a password hash or personal number |
| Unsafe GitHub Actions workflow | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | `${{ github.event.pull_request.title }}` inside `run:`, `pull_request_target` that checks out the pull request's code, `write-all`, third-party actions on a tag, `curl \| sh` |
| Unsafe container image | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | a Dockerfile that runs the app as root, builds on `:latest`, or pipes a download into a shell (secrets in `ENV` / `ARG` are `hardcoded-secret`) |
| Prompt injection (LLM01) | [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) | request input written into the system prompt (OpenAI, Anthropic, Vercel AI SDK, Gemini, LangChain, Python and JS); rated high when the model has tools |
| Model output used unsafely (LLM05) | [OWASP LLM05](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/) | the model's answer passed to `eval`, `exec`, raw SQL, a file path, or `dangerouslySetInnerHTML` / `innerHTML` in a chat UI |
| Tool gives the model too much power (LLM06) | [OWASP LLM06](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) | AI SDK `tool()`, MCP `server.tool()`, LangChain / FastMCP / OpenAI Agents tools that run a shell, SQL, a file read or a fetch with the model's arguments |
| Unsafe AI agent configuration | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | hidden Unicode in `AGENTS.md` / `.cursorrules` / `CLAUDE.md` (rules file backdoor), injected instructions, unpinned `npx -y` MCP servers, secrets in `.mcp.json`, `chat.tools.autoApprove`; bidi overrides in code (Trojan Source) |
| Suspicious dependency (`--audit`) | [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html) | a dependency npm / PyPI does not know (a name an AI invented: slopsquatting), one letter off a popular package, or almost never downloaded |
| Price set by the client | [CWE-602](https://cwe.mitre.org/data/definitions/602.html) | `stripe.paymentIntents.create({ amount: req.body.amount })`, `unit_amount` from the request in a Checkout Session, PayPal `amount.value` (JS and Python; a Stripe Price id or `price * quantity` is fine) |
| Insecure Role Assignment | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | pattern match (role/admin field read from client input) |
| Insecure File Upload | [CWE-434](https://cwe.mitre.org/data/definitions/434.html) | pattern match (upload filter trusts Content-Type only) |
| Username Enumeration | [CWE-203](https://cwe.mitre.org/data/definitions/203.html) | pattern match (distinct login error messages) |
| Code Injection | [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | `eval` / `new Function` / `vm.run*` / `math.eval` taint tracking |
| Open Redirect | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | `res.redirect` / Next.js `redirect()` taint tracking (fixed same-site prefixes are fine) |
| NoSQL Injection | [CWE-943](https://cwe.mitre.org/data/definitions/943.html) | request objects reaching Mongo queries, and dynamic `$where` strings |
| Insecure Deserialization | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | `unserialize` (node-serialize) taint tracking |
| XXE | [CWE-611](https://cwe.mitre.org/data/definitions/611.html) | XML parsed with `noent: true` taint tracking |
| Supabase Row Level Security | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) | SQL migrations: tables served by the API without RLS, `USING (true)` policies, "signed in" as ownership, `user_metadata` in policies, views without `security_invoker`, `SECURITY DEFINER` functions, open storage buckets |
| Supabase auth misuse | [CWE-863](https://cwe.mitre.org/data/definitions/863.html) | `getSession()` trusted on the server, roles read from `user_metadata` |
| Firebase security rules | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) | `firestore.rules`, `storage.rules`, `database.rules.json`: `if true`, test-mode rules, signed-in-only writes, open private paths |
| Insecure CORS | [CWE-942](https://cwe.mitre.org/data/definitions/942.html) | `cors({ origin: true, credentials: true })`, a reflected `Origin` header with credentials |
| Insecure JWT use | [CWE-347](https://cwe.mitre.org/data/definitions/347.html) | `none` algorithm, `ignoreExpiration`, `jwt.decode()` trusted without `verify`, tokens that never expire |
| Missing rate limit on sign-in | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | a login or one-time-code endpoint that checks the credential itself, in a project with no rate limiting anywhere |
| Weak cryptography | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | MD5 / SHA-1 over passwords, `Math.random()` / `random` / `rand()` for tokens, bcrypt cost below 10, ECB / DES / RC4 (JS, Python, PHP) |
| Insecure cookie | [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html) | login cookie without `HttpOnly`, `secure: false`, `SESSION_COOKIE_SECURE = False` |
| Certificate verification off | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, `CURLOPT_SSL_VERIFYPEER` false |
| Regex injection / ReDoS | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) | `new RegExp(req.query.q)`, `re.search(q, ...)`, `preg_match($_GET[...], ...)` taint tracking |
| Debug endpoint exposed | [CWE-215](https://cwe.mitre.org/data/definitions/215.html) | `res.json(process.env)`, `jsonify(dict(os.environ))`, `phpinfo()`, `print_r($_ENV)`, an unguarded `/debug` route, GraphQL introspection left on |
| Security headers not set | [CWE-693](https://cwe.mitre.org/data/definitions/693.html) | a web app that serves pages and sets no CSP / X-Content-Type-Options / X-Frame-Options / HSTS anywhere in the project (low confidence) |
| Secrets in public folders | [CWE-538](https://cwe.mitre.org/data/definitions/538.html) | `.env`, keys, database dumps and `.git` inside `public/` or an `express.static` folder; `express.static(__dirname)` at the project root |
| Vulnerable dependencies (optional, `--audit`) | [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) | known advisories for the packages in your lock file: `npm audit` for npm, OSV.dev for Go, Python, PHP, Rust, Ruby and Java (the one feature that uses the network) |
| Mass assignment | [CWE-915](https://cwe.mitre.org/data/definitions/915.html) | the whole request body written to the database (`User.create(req.body)`, `data: body`, `new User(req.body)`) |
| Prototype pollution | [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html) | request data deep-merged (`_.merge`, `deepmerge`, `$.extend(true, ...)`) or used as the keys of `a[k1][k2] = v` |
| Webhook without signature check | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | Stripe / Lemon Squeezy / Paddle handlers that act on payment events without verifying the signature |
| Token in browser storage | [CWE-922](https://cwe.mitre.org/data/definitions/922.html) | `localStorage.setItem("token", ...)`, `sessionStorage`, a login cookie written from JavaScript |
| Debug mode left on | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) | Flask `app.run(debug=True)`, Django `DEBUG = True`, PHP `display_errors` / `phpinfo()` |
| Hard-coded secrets | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | provider token formats (AWS, GitHub, Stripe, OpenAI/Anthropic, Slack, Supabase `service_role`, private keys, DB URLs), guessable `jwt.sign` / `session` secrets, credentials by name, secrets behind `NEXT_PUBLIC_`-style prefixes, committed `.env` files |

**Languages: JavaScript / TypeScript, Python, PHP, Go and Java.** Java (Spring MVC / WebFlux, Servlets, JAX-RS, Micronaut, Spark, Javalin and Spring Security; new in 0.11.0) is covered by SQL, command, path,
SSRF, redirect, XSS, deserialization and expression injection, plus access control in Spring controllers (IDOR, admin routes, entities in responses, mass assignment, sign-in without a rate limit), CSRF / open routes in Spring Security, CORS, weak crypto, certificate checks, cookies, JWT, XXE and secrets (see docs/rules.md). Go (net/http, gin, echo, fiber, chi, gorilla/mux, httprouter; new in 0.10.0) is covered by SQL, command, path,
SSRF, redirect, XSS and template injection, plus weak crypto, TLS verification, cookies, JWT, CORS, pprof and secrets (see docs/rules.md). Python (Flask, FastAPI, Django) and PHP (plain scripts, Laravel) get the same kind of
data-flow check: SQL injection, command injection, `eval` / template / file-inclusion injection, unsafe deserialization, path traversal,
SSRF, open redirect, reflected XSS, plus mass assignment (Laravel), `@csrf_exempt`, a JWT decoded without verification, debug mode and
hard-coded secrets. Typed FastAPI parameters (`int`, `UUID`...) and Flask `<int:id>` converters are understood as safe. Helpers defined in
the project's own functions are followed across files (imports, class methods, up to three calls deep), checks such as `isdigit()` / `is_numeric()` / `in_array()` clear the
value, and a template that prints a variable raw (`|safe`, `{!! !!}`) is XSS. Variables shared through `include` are followed. See
[docs/rules.md](docs/rules.md#python-and-php). The grammars are optional packages (`tree-sitter-python`, `tree-sitter-php`): if one cannot be
installed on your machine those files are reported as skipped, never silently.

**JavaScript frameworks:** Express, Fastify, Koa, Next.js (App Router, Pages API, Server Actions), **SvelteKit** (`+server`, form actions, `load`),
**Remix / React Router** (`loader`, `action`), **Nuxt / Nitro** (`server/api`, h3 readers), **tRPC** (`input` of `publicProcedure` /
`protectedProcedure`) and **Hono**: request data is followed from each framework's way of reading it, and handlers that change data
without checking the caller (or change someone else's record) are reported. Prisma `$queryRawUnsafe` / `$executeRawUnsafe` are SQL sinks.

[docs/what-it-catches.md](docs/what-it-catches.md) shows each headline rule on a few lines of code: the mistake, what the scanner says, the fix.

See [docs/rules.md](docs/rules.md) for how each rule works and its known
false-positive/false-negative tradeoffs, and
[docs/attack-playbook.md](docs/attack-playbook.md) for a hands-on guide to
testing every one of these (plus 2FA bypass and a couple of IDOR variants
that need manual testing — the scanner can't catch everything).

## How it works

1. **Parse** — each `.js`/`.jsx`/`.ts`/`.tsx` file is parsed into a real AST
   with Tree-sitter (not regex).
2. **Taint-track** — for the five data-flow rules, the analyzer finds
   "source" expressions — Express's `req.params`/`req.query`/`req.body`, or
   Next.js App Router's `request.nextUrl.searchParams.get(...)`,
   `request.cookies.get(...)`, `request.json()` (see
   [docs/rules.md](docs/rules.md#sources-shared-by-all-five-data-flow-rules))
   — follows them through local variable assignments and template-literal
   interpolation, and checks whether a "sink" call (`db.query`, `res.send`,
   `exec`, `fs.readFile`, ...) uses the tainted value. When the value is
   handed to **another function — in the same file or in another one** — the
   scanner follows it there (`routes/users.js` -> `services/users.js` ->
   `db.query`) and reports the call where the request data enters (see
   [Scope & limitations](#scope--limitations)).
3. **Report** — findings come out as colored terminal text, JSON, or
   [SARIF](https://sarifweb.azurewebsites.net/) (drop straight into GitHub
   code scanning).

## Install

```bash
# no install, one-off run (command line):
npx security-hub scan .

# prefer clicking over typing? open the local web interface:
npx security-hub ui

# or install the CLI globally:
npm install -g security-hub
```

Working on the scanner itself, or want to run it from source:

```bash
git clone https://github.com/dam1r-dev/security-testing-hub.git
cd security-testing-hub
npm install
npm run build
```

## Website

Live at **https://dam1r-dev.github.io/security-testing-hub/**. `site/` is a static page: a landing, the quick start, and a **scanner that runs
in the browser**: drop your project folder on it and the same scanner as the command line (tree-sitter compiled to
WebAssembly, in a Web Worker) shows the score, the mascot's mood, the findings and a fix prompt for each, on your
computer; nothing is uploaded (see [docs/web-scanner.md](docs/web-scanner.md) for how it works and what it does
not do). It also opens the JSON from `security-hub scan . --format json`. To publish it on GitHub Pages: Settings -> Pages -> Source: *GitHub
Actions*, then add the repository variable `PAGES_ENABLED = true`; `.github/workflows/pages.yml` deploys it on every
change under `site/`. The mascot images are three files in `site/assets/` (see the README there).

## Web interface (no terminal needed)

```bash
npx security-hub ui            # opens http://127.0.0.1:4173 in your browser
npx security-hub ui ./my-app   # same, with a folder pre-filled
```

Pick a project folder (or paste its path), click **Scan**, get the 0-100 score, a
**"Copy prompt for my AI assistant"** button on every finding (paste it into Cursor / Claude / Copilot and get the
fix; also `security-hub scan . --format prompt`),
filterable findings and a downloadable HTML report. The page is available in
English, Russian and Kazakh. It runs entirely on your machine: the server listens
on `127.0.0.1` only, requires a per-run token on every request, and your code is
never uploaded anywhere. `--port <n>` changes the port, `--no-open` skips opening
the browser.

## VS Code

[packages/vscode](packages/vscode) is an extension that shows the findings in the Problems panel with a quick fix that copies the fix
prompt for your AI assistant. It is early: built and tested here, not yet run in an editor by its author, and not on the Marketplace.
See its README to try it (F5 in VS Code).

## GitHub Action (scan every pull request)

```yaml
# .github/workflows/security.yml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: dam1r-dev/security-testing-hub@v0
        with: { fail-on: high }
```

On a pull request it reports **only what the change touches** — inline annotations in the diff, one
summary comment with the 0–100 score (updated on each push), and the job summary — while still analysing the
whole project, so a changed handler that feeds an unchanged query helper is caught. Optional SARIF upload to
the Security tab. Full reference: [docs/github-action.md](docs/github-action.md). The same filtering is
available on the command line: `security-hub scan . --changed-since origin/main`.

## Usage

If you installed the CLI (`npm install -g security-hub` / `npx security-hub`),
drop the `npm run scan --` prefix below and just run `security-hub scan ...`
directly. Running from a source checkout uses the `npm run scan --` form
instead (it's just `node packages/cli/bin/security-hub.js` under the hood):

```bash
# Scan a directory, human-readable output
npm run scan -- scan ./my-express-app

# JSON, for scripting
npm run scan -- scan ./my-express-app --format json

# SARIF, for GitHub code scanning / other SAST dashboards
npm run scan -- scan ./my-express-app --format sarif --out results.sarif

# HTML report you can open in a browser — a colored 0-100 score, severity
# breakdown, and a filterable findings list. Defaults to security-report.html.
npm run scan -- scan ./my-express-app --format html

# CI gate: exit 1 if anything critical/high is found
npm run scan -- scan ./my-express-app --fail-on high
npm run scan -- scan ./my-express-app --changed-since origin/main   # report only files changed vs. a branch
npm run scan -- scan ./my-express-app --format markdown             # PR-comment style report (also: github = annotations)
npm run scan -- scan ./my-express-app --audit                       # also known-vulnerable dependencies (npm audit / OSV.dev: the one network call)
```

Every format includes a **0-100 score** (also shown as a colored line at the
end of `text` output): 100 minus a penalty per finding, weighted by severity
*and* by the rule's own confidence (a low-confidence heuristic hit costs less
than a taint-tracked, high-confidence one). Green ≥80, yellow 50-79, red
<50. It's a skimmable signal for "did this get better or worse", not a
certification — see [docs/rules.md](docs/rules.md) for what each rule can
get wrong. The math lives in `packages/scanner/src/output/score.ts`.

Try it against the bundled, deliberately-broken fixture apps:

```bash
npm run scan -- scan examples/vulnerable-express-app
npm run scan -- scan examples/vulnerable-nextjs-app
```

## Fixing what can be fixed (`security-hub fix`)

```bash
npx security-hub fix .           # shows a diff of what it would change; changes NOTHING
npx security-hub fix . --write   # applies it
npx security-hub fix . --only hardcoded-secret --write
```

Only fixes that are mechanical and certain are done automatically; everything else is listed under "Left for you" with the
reason, and for the rest `scan --format prompt` gives your AI assistant a ready prompt.

| Rule | What the fix does |
|---|---|
| `sql-injection` | moves the values out of the SQL text into bound parameters: `` db.query(`... WHERE id = ${id}`) `` becomes `` db.query(`... WHERE id = $1`, [id]) `` (`pg` style `$1`, `mysql` / `sqlite` style `?`, Sequelize `{ replacements: [...] }`; quoted values and `LIKE '%${x}%'` patterns are handled). Left alone: a value used as a table or column name (`FROM ${t}`, `ORDER BY ${c}`), an `IN (${list.join()})`, a query that already has a values array, an unrecognised driver |
| `insecure-jwt` | adds `{ expiresIn: "1h" }` (or `.setExpirationTime("1h")`), drops `"none"` from `algorithms`, replaces `algorithm: "none"` with `"HS256"`, removes `ignoreExpiration: true`. `jwt.decode()` needs a decision and is left to you |
| `hardcoded-secret` | replaces the literal with `process.env.NAME` (named after the variable, property or the call it configures: `API_KEY`, `SESSION_SECRET`, `JWT_SECRET`), writes the **value** to `.env`, the **name** to `.env.example`, and adds `.env` to `.gitignore`. A hard-coded fallback next to `process.env.X \|\|` is removed. Browser apps (no server framework in `package.json`) and `"use client"` files are left alone: an environment variable would be public there too |
| `insecure-cors` | `origin: true` / a catch-all regex / an allow-all callback becomes the list in `ALLOWED_ORIGINS` (comma separated; added to `.env.example`) |
| `xss` | wraps the value the response puts into HTML in `escapeHtml(...)`: `` res.send(`<h1>${name}</h1>`) `` becomes `` res.send(`<h1>${escapeHtml(name)}</h1>`) `` (also `"<p>" + name`, `res.send(req.query.q)`, `new Response(html, ...)`), and adds a small `escapeHtml` helper to the end of the file unless one is already there. A value that reaches the response through another call, or in another file, is left to you |
| `open-redirect` | wraps the redirect target in `safeRedirect(...)`, a helper added to the file that lets only a path on your own site through (`/dashboard`: yes; `//evil.com`, `https://evil.com`, `/\evil.com`, `@evil.com`: no, the redirect goes to `/`): `res.redirect(302, next)` becomes `res.redirect(302, safeRedirect(next))`; in `` `${origin}${next}` `` only `next` is wrapped |
| `supabase-rls` | one new migration `supabase/migrations/<timestamp>_enable_row_level_security.sql` with `ENABLE ROW LEVEL SECURITY` for every open table and a commented example policy per table |

Safety: the preview never prints a secret (removed lines show `<hidden>`, `.env` shows `<the value moved out of your
source code>`); `--write` refuses to touch a file with uncommitted changes in a git repository (use `--force` to
override), so `git diff` always shows exactly what the fixer did; in a folder without git every changed file is first
copied to `<name>.security-hub.bak`. After writing, it scans again and prints how many findings it handles before and
after. It always ends with a **TODO** list: rotate the secrets it moved (the old value stays in the git history), set
`ALLOWED_ORIGINS`, write the RLS policies before deploying the migration (with RLS on and no policy, the browser can no
longer read or write those tables).

## Hands-on labs

Beyond static scanning, `labs/` has runnable Docker labs — a real vulnerable
app you exploit for real, not just a scanner finding to read.

```bash
npm run lab:sql-injection:up      # starts the lab on localhost:3300
# ... follow labs/sql-injection/README.md to exploit it ...
npm run lab:sql-injection:down    # stop and clean up

# or let the CLI drive it:
node packages/cli/bin/security-hub.js lab sql-injection
```

`npm run lab:sql-injection:e2e` runs the whole thing non-interactively: it
proves the vulnerable version leaks the flag via SQL injection, then proves
the parameterized-query fix actually closes it — the same check CI runs on
every push. Currently just SQL Injection; more labs (XSS, CSRF, ...) are a
post-MVP goal (see [docs/dev-plan.md](docs/dev-plan.md)).

## Silencing a finding that is wrong (or accepted)

Every scanner is sometimes wrong, and some findings are real but accepted. You can hide them
without turning the rule off — and the report always says how many were hidden:

```js
// security-hub-ignore -- internal admin tool, input comes from a signed job
db.query("SELECT * FROM jobs WHERE id = " + jobId);

db.query(sql); // security-hub-ignore sql-injection
```

- The comment goes **on the flagged line or on the line directly above it** (`//` or `/* */`).
- Without rule names it hides every finding on that line; `security-hub-ignore xss, sql-injection`
  limits it to those rules (ids as in the table above). Text after `--` is a free-form reason.
- Whole files and folders: put patterns in a **`.security-hub-ignore`** file in the scanned folder
  (one per line, `#` for comments), or pass `--ignore <pattern>` (repeatable):

  ```text
  # generated and legacy code
  scripts/legacy/
  *.mock.js
  src/**/fixtures
  ```

  Patterns work like a small subset of `.gitignore`: no slash = any depth, a slash = relative to the
  scanned folder, `**` crosses folders, a trailing `/` means a folder.
- Test folders (`test`, `tests`, `__tests__`, `e2e`, ...) and `*.test.*` / `*.spec.*` files are skipped
  by default because they are full of fake credentials and requests; `--include-tests` scans them.

## Project settings and adopting the scanner in an old project

**`.security-hub.json`** in the scanned folder keeps a team's choices in one place instead of in every script and workflow
(a schema for editors: [docs/security-hub.schema.json](docs/security-hub.schema.json)):

```json
{
  "$schema": "https://raw.githubusercontent.com/dam1r-dev/security-testing-hub/main/docs/security-hub.schema.json",
  "ignore": ["legacy/", "scripts/**"],
  "disable": ["csrf", "missing-rate-limit"],
  "severity": "medium",
  "failOn": "high",
  "includeTests": false
}
```

`ignore` adds path patterns (same syntax as `.security-hub-ignore`), `disable` switches rules off (the report says how many
findings that hid), `severity` is the lowest severity reported, `failOn` makes `scan` exit 1. Flags (`--severity`,
`--fail-on`, `--include-tests`, `--ignore`) and Action inputs win over the file; `--config <file>` reads another file and
`--no-config` ignores it. A typo is an error, never silently ignored (a setting that does nothing is how a project
believes a rule is off when it is not).

**`security-hub baseline`** is for a project that already has findings. It records them in
`.security-hub-baseline.json`; commit that file, and from then on `security-hub scan` and the GitHub Action report **only
new findings** (so `--fail-on` and the pull request check stay useful from day one) and say how many old ones are hidden:

```bash
npx security-hub baseline .          # once: record what is there today
npx security-hub scan . --fail-on high   # now fails only on NEW findings
npx security-hub scan . --no-baseline    # see everything again
npx security-hub baseline .          # refresh after fixing old ones (the scan tells you when entries went stale)
```

A finding is matched by its rule, its file and the text of the flagged line, not by its line number, so edits elsewhere in
the file do not make old findings look new; the same line flagged a second time is a new finding. A hard-coded secret is
matched by the name it is assigned to and never by its value, so the file holds no secret and no hash of one.

## Scope & limitations

This is a v1 MVP, built to a **realistic** plan (see
[docs/dev-plan.md](docs/dev-plan.md)) rather than an idealized one:

- **JavaScript / TypeScript, Python, PHP, Go and Java.** Python, PHP, Go and Java are newer and
  less measured (see docs/validation.md). Go (0.10.0), Java (0.11.0) and the language-model / AI agent rules (0.12.0) are the youngest: checked on 15 and 11 real projects, no stored XSS or
  field-to-field flows yet, JSP / Thymeleaf templates are not read, and calls through interfaces with several implementations are not followed.
- **Taint follows calls, not return values.** Request data is tracked through
  local variables, destructuring and template strings, and **into** the
  project functions you pass it to — across files, through `require`/`import`
  (including `@/` and tsconfig `paths` aliases), object literals, classes,
  constructor functions and `this.method()`, up to six calls deep. What it does
  *not* follow: data coming **back** from a function (`const q = buildQuery(x);
  db.query(q)`), callbacks, values stored in object fields, dependency-injection
  containers and dynamic `require`. A value wrapped in a call such as
  `parseInt(x)` or `sanitize(x)` is treated as cleaned. Anything the resolver
  cannot identify is skipped, so the failure mode is a missed finding, not an
  invented one.
- **Target false-positive rate: 25–30%**, false-negative rate: <10%. For
  comparison, Snyk sits around 15–20% FP and SonarQube around 20–30% FP —
  a v1 tool from a solo dev landing in that range is an honest result, not
  a bug. Expect to triage findings, not treat every one as gospel.
- **CSRF, IDOR, Broken Access Control, Insecure Role Assignment, Insecure
  File Upload and Username Enumeration are heuristic/pattern checks, not
  taint-based** — each is documented in [docs/rules.md](docs/rules.md)
  with its specific known false-positive shapes. CSRF, for example, assumes
  cookie/session-based auth; pure bearer-token APIs aren't CSRF-exploitable
  and should be filtered out manually for now.
- **Skipped by default:** `node_modules`, `.git`, `dist`, `build`, `coverage`, `.next`, `generated`/`__generated__`, `vendor`, test directories and `*.test.*` / `*.spec.*` / `*.min.js` files; minified files and third-party libraries copied into `public/` are skipped with a note (see [docs/rules.md](docs/rules.md#what-gets-scanned)). Measured results on real open-source projects, including what the scanner misses: [docs/validation.md](docs/validation.md).
- **Two attack classes have no rule at all**: 2FA bypass (needs modeling
  session/request-flow state) and detecting a password field leaked in an
  API response body (needs modeling response shapes). Both are documented
  as manual-testing checklist items in
  [docs/attack-playbook.md](docs/attack-playbook.md).
- **Next.js dynamic route segments** (the `{ params }` second handler
  argument, e.g. `export async function GET(request, { params })`) aren't
  recognized as a taint source yet — `params` alone is too generic a name to
  match safely without more context. `searchParams`/cookies/body readers are covered.
- **`csrf`/`idor`/`broken-access-control` now understand Next.js App
  Router too** — a route's path comes from its folder structure
  (`app/api/accounts/[accountId]/route.ts`, including route groups like
  `(admin)`), not a string literal, and `idor`/`broken-access-control`
  recognize common Next.js session helpers (`getServerSession`, `auth()`,
  `currentUser()`) as ownership/auth evidence. `broken-access-control` also
  checks for a project-root `middleware.ts` mentioning an auth check before
  flagging — Next.js commonly centralizes access control there instead of
  per-route — but can't verify its `matcher` actually covers the specific
  route (that needs evaluating Next.js's matcher syntax, out of scope for
  v1), so it can still miss a route that middleware *should* cover but
  doesn't. `insecure-role-assignment`/`insecure-file-upload`/
  `username-enumeration` are still Express-pattern-only.

## Project layout

```
packages/
  scanner/   core: Tree-sitter parsing, taint analysis, analyzers, SARIF/HTML/score output
  cli/       `security-hub` command-line interface
examples/
  vulnerable-express-app/   deliberately vulnerable Express fixture app (do not deploy)
  vulnerable-nextjs-app/    same idea, Next.js App Router style (do not deploy)
labs/
  sql-injection/   runnable Docker lab: exploit it, then verify the fix
docs/        rule docs, dev plan, attack playbook (EN/RU/KK)
```

## Contributing

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). This project
follows a [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Security Testing Hub reads code written by somebody else, so its own security is reviewed: see [SECURITY.md](SECURITY.md) to report a problem
and [docs/security-audit.md](docs/security-audit.md) for what was found and fixed.

## Disclaimer

This tool is for **defensive** use: finding and fixing vulnerabilities in
code you own or are authorized to test. Findings can include false
positives and false negatives — it is a helper, not a replacement for
security review. Only scan and test applications you have permission to
assess.

## License

[MIT](LICENSE)
