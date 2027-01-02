# Rule reference

`sql-injection`, `xss`, `command-injection`, `path-traversal`, `ssrf`,
`code-injection`, `open-redirect`, `insecure-deserialization` and `xxe`
share one engine: **source → alias propagation → sink**. Inside a function
the engine follows local variables, destructuring and template strings; across
functions it uses *summaries* (see below). See
[README.md](../README.md#scope--limitations) for what is and isn't followed.

## Hiding findings

`// security-hub-ignore [rule-id, ...] [-- reason]` on the flagged line or the line directly above hides
it (all rules if none are named); a `.security-hub-ignore` file or `--ignore <pattern>` skips whole paths;
`--include-tests` scans test folders. Hidden findings are counted in the report (`suppressedCount` in the
JSON output), never dropped silently. See the README for the pattern syntax.

## What counts as a dangerous argument, and what cleans a value

A sink only fires through the argument that matters: the query **text** of `db.query(sql, values)`, the
**path** of `fs.writeFile(path, data)`, the **target** of `redirect(url, { headers })`, the **URL** of `fetch(url,
options)`. A tainted value in the bound parameters, the file content or a header is not an injection through that
sink. A value that went through a **cleaning call** is no longer tainted: numeric coercion (`parseInt`, `Number`),
hashing (`hash*`, `md5`, `sha*`), escaping / sanitising (`escape*`, `sanitize*`, `encodeURIComponent`, `quote*`).
`String(x)` and `x.toString()` change nothing and are not on the list. A value picked from a **list after a
membership check** (`ALLOWED.includes(x) ? x : "jpg"`) is treated as validated, and so is one **looked up by a
user-chosen key** (`TABLE[req.query.name]`).

## How data is followed across functions and files

For every project function, per rule, the engine works out **which parameters
reach a dangerous call** — directly, or by being passed on to another function
that does (up to six calls deep; recursion is cut off). At each call site that
passes request data into such a parameter, the finding is reported **at the call
site**, where the user input is visible, and its message says where the dangerous
call is:

```text
routes/users.js:8   User-controlled input ('req.query.owner') flows into a SQL query ...
                    The value is passed to findByOwner() and reaches the vulnerable call at
                    services/report-service.js:8.
```

How a call is resolved to a function (name-based, no type checker):

| Form | Example |
|---|---|
| Same-file function | `find(req.query.q)` |
| CommonJS | `const svc = require("./svc"); svc.find(x)`, `const { find } = require("./svc")`, `exports.f = ...`, `module.exports = { f }` / `= function` / `= Class` |
| ES modules | `import { f }`, `import f`, `import * as ns`, `export default`, barrel files (`export * from`, `export { x } from`) |
| Path aliases | `@/…`, `~/…`, and `compilerOptions.paths` / `baseUrl` from `tsconfig.json` / `jsconfig.json` |
| Objects & classes | `const dao = { find() {} }`, `new Service().find(x)`, `this.helper(x)`, `extends`, constructor functions with `this.find = function`, `Ctor.prototype.find = ...` |

Only the **dangerous argument** counts: for `query(sql, params)` only `sql` is a
sink slot, so `query("... WHERE id = ?", [req.params.id])` stays clean. A value
wrapped in a call (`parseInt(x)`, `escape(x)`) or used only as a table key
(`CONFIG[req.query.name]`) is not treated as tainted.

**Values that come back out of a function** are followed too, with the same precision rule:

```js
function buildQuery(name) { return "SELECT * FROM users WHERE name = '" + name + "'"; }
const q = buildQuery(req.query.name);   // q carries the input
db.query(q);                             // reported

function getId(req) { return req.params.id; }   // a call that RETURNS request input is a source
db.query("... WHERE id = " + getId(req));        // reported
```

A parameter counts as returned only when it is used **directly** in the returned expression (concatenation, a template
literal, the bare name, a ternary branch). Passing it through another call (`return escape(name)`,
`return parseInt(id)`) is a cleaning step the engine cannot see into, so it contributes nothing. A helper is never
followed when its own name says it cleans or checks (`sanitize*`, `escape*`, `validate*`, `safe*`, `verify*`, `check*`,
`toInt`, `hash*`, ...), or when it tests the value before returning it (`if (!ALLOWED.includes(v)) return "a";`,
`return next.startsWith("/") ? next : "/"`). What a condition decides is not part of the value either:
`token ? table[token] : undefined`, `a === b` and `!x` do not carry `token`. A helper wrapped in `asyncHandler(...)`,
`catchAsync(...)`, `cache(...)` or `memoize(...)` resolves to the wrapped function.

**Not followed** (reported as a limitation, never guessed): callbacks, values stored in object fields,
dependency-injection containers, dynamic `require(variable)`, factory functions that return objects,
and calls on objects whose class can't be determined by name.

### Next.js Server Actions

A function in a file that starts with `"use server"` (every exported async function in it) or with `"use server"` as the
first statement of its body is a Server Action: a **public POST endpoint** whose arguments (`formData`, an id,
`prevState`) come from the browser. They are request input for every data-flow rule above, so
`db.query("... '" + name + "'")` inside an action is reported like it would be in a route handler. Two heuristic checks
are specific to actions:

- `broken-access-control` (high, medium confidence): an action that changes data (`prisma.x.create/update/delete`,
  `db.x.insert`, `.from("t").insert/update/delete`, `setDoc`, ...) and never checks who is calling: no `auth()`,
  `getUser()`, `getServerSession()`, `currentUser()`, `requireUser()`-style call in it or in a helper it calls (two
  levels deep, across files), no session cookie read. Not reported for actions named like `login`, `signUp`,
  `contact`, `subscribe`, `resetPassword` (they run before sign-in), for non-mutating actions, or when every change goes
  through a Supabase client built from the request's cookies: Row Level Security is the check there and the
  `supabase-rls` rule reads the policies. A service-role / admin client does not get that exemption.
- `idor` (high, low confidence): the action checks that someone is signed in, then changes the record whose id the
  browser sent (an `id` / `xId` parameter or `formData.get("todoId")`) with no sign that the record belongs to the
  caller: no `userId` in a query filter, no comparison with the caller's id, no `verify…Ownership()` helper.

The rest (`csrf`, `idor`, `broken-access-control`,
`insecure-role-assignment`, `insecure-file-upload`, `username-enumeration`)
are pattern/heuristic checks — they don't need a data-flow sink because the
bug is structural (a missing check, a trusted client value) rather than
"tainted data reached a dangerous call". See
[docs/attack-playbook.md](attack-playbook.md) for how to verify any of these
by hand, and for the two attack classes (2FA bypass, response-field
disclosure) that have no rule at all.

## What gets scanned

`scanPath` skips: `node_modules`, `.git`, `dist`, `build`, `coverage`, `.next`,
`generated` / `__generated__` (machine-written code), `vendor` / `vendors`
(bundled libraries), test directories (`test`, `tests`, `__tests__`,
`__mocks__`, `e2e`, `cypress`), and `*.test.*`, `*.spec.*`, `*.min.js` files.
Files that are skipped **with a note** in the report: a file over 2 MB, a minified file without `.min` in its name (very long
lines), and a third-party library or bundle copied in as a plain file: JavaScript with a bundler's output at the top
(`webpackBootstrap`, `__webpack_require__`), or with a library's licence banner (`/*!`, `@license`, "Released under the MIT
license") in a folder of static files (`public`, `static`, `assets`, `plugins`, `lib`, ...).
Test code was the biggest false-positive source on real projects — see
[validation.md](validation.md). Pass a single test file path explicitly to
scan it anyway.

Besides source files, `.env*` files (not templates like `.env.example`) are checked for committed secrets
— see [`hardcoded-secret`](#hardcoded-secret-high--critical--pattern-match-no-sink).

## Sources (shared by all five data-flow rules)

Defined once in `src/analyzers/sources.ts` so every rule stays in sync:

- **Express / Fastify:** `req.params`, `req.query`, `req.body`, `req.cookies`, `req.headers`, `req.file(s)`
  (also spelled `request.…`), with or without a property/index access, e.g. `req.params.id`.
- **Koa:** `ctx.query`, `ctx.params`, `ctx.request.body`, `ctx.headers`, `ctx.cookies`, ...
- **Hono:** `c.req.param()`, `c.req.query()`, `c.req.json()`, `c.req.parseBody()`, `c.req.header()`, ...
- **Destructured handler parameters:** `async ({ body, file }: Request, res) => ...` and Remix's
  `({ request, params })` bind names that carry request data from the first line. A first parameter is treated
  as a request only when its type mentions `Request` / `Args` or a `res` / `response` / `reply` parameter follows,
  so an ordinary `function Card({ body })` is not.
- **Next.js App Router / Web Request API:** `request.nextUrl.searchParams.get(...)`,
  `new URL(request.url).searchParams.get(...)` (including the common
  `const { searchParams } = new URL(request.url)` destructured form),
  `request.cookies.get(...)`, and body readers `request.json()` / `.text()` / `.formData()`.
  Dynamic route segments arrive as the second handler argument, `GET(request, { params })`
  (also `await params` in Next 15, and `context.params.id`).

## `sql-injection` (critical)

- **Sinks:** any call whose callee ends in `.query`, `.execute`, `.raw`, or
  `.prepare` (covers `db.query`, `pool.execute`, `knex.raw`,
  `sequelize.query`, `db.prepare` as used by `better-sqlite3`/`node:sqlite`, ...).
- **Not flagged:** calls whose first argument is a static string with no
  `${...}` interpolation and a second argument — the parameterized-query
  pattern (`db.query("... WHERE id = ?", [id])`).
- **Known gap:** doesn't verify the second argument is actually an
  array/object of bind params — a call shaped like `db.query("...")` with a
  static first arg is always treated as safe even if it takes no params at all.

## `xss` (high)

- **Sinks:** `res.send(...)`, `res.write(...)`, `res.end(...)` (object name
  must be `res` or `response`).
- **Views (since 0.8):** `res.render("page", { bio: req.body.bio })` (also `reply.view`, `ctx.render`, `c.render`) is checked against the
  template. The view is found in the project's `views` / `templates` folder (with or without its extension) and so are the partials it
  includes (`<%- include('nav') %>`, `include nav`, `{{> nav}}`, `{% include "nav.njk" %}`). A handed-in value is reported only when
  the view prints that key **raw**: EJS `<%- bio %>`, Pug `!{bio}` / `p!= bio`, Handlebars `{{{bio}}}` / `{{& bio}}`, Nunjucks / Swig
  `{{ bio | safe }}`. `<%= bio %>`, `#{bio}`, `{{bio}}` escape and are not reported; neither is a raw print wrapped in an escaping
  function (`escapeHtml(bio)`, `DOMPurify.sanitize(bio)`). A layout that wraps the view implicitly (`{{{body}}}`) is not followed.
- **Escaping switched off:** `swig.setDefaults({ autoescape: false })`, `nunjucks.configure(..., { autoescape: false })`,
  `new nunjucks.Environment(loader, { autoescape: false })` and `Handlebars.compile(src, { noEscape: true })` are a finding of their own
  (every `{{ value }}` is then raw, and the value is usually stored data the flow analysis cannot see). While such a setting exists
  in the project, a plain `{{ value }}` in a Swig / Nunjucks / `.html` view counts as a raw print too.
- **Not followed:** values read from the database (stored XSS) are not the caller's for the flow analysis, so `res.render("page", { posts })` is
  reported only through the escaping-off finding; a `...spread` in the data object; a data object built in a variable.

## `command-injection` (critical)

- **Sinks:** `exec(...)`, `execSync(...)` (from `child_process`) — these run
  their string argument through a shell.
- **Not flagged:** `execFile`/`spawn` with an argv array — the shell never
  re-parses the string, so string-building into them isn't this bug class.

## `path-traversal` (high)

- **Sinks:** `fs.readFile`/`readFileSync`/`writeFile`/`writeFileSync`/
  `appendFile`/`appendFileSync`/`unlink`/`unlinkSync`/`createReadStream`/
  `createWriteStream`/`open`/`openSync` (object must be `fs`, `fsPromises`,
  or `promises`).
- **Confidence: low** — this rule can't currently see whether the path is
  later resolved and checked against a base directory before use, which is
  a common (and sufficient) mitigation. Expect a higher false-positive rate
  here than the other rules until that's added.

## `csrf` (medium) — heuristic, not taint-based

- **Express:** flags `app.post/put/delete/patch(...)` and
  `router.post/put/delete/patch(...)` registrations in any file that
  contains **no** occurrence of `/csrf/i` anywhere (covers `csurf`,
  `req.csrfToken()`, a custom `csrfProtection` middleware, etc.).
- **Next.js App Router:** flags `export async function POST/PUT/DELETE/PATCH`
  handlers in a `route.ts` file under the same "no `/csrf/i` anywhere in the
  file" rule. Doesn't apply to Server Actions (`"use server"` functions) —
  those aren't `route.ts` files, and Next.js has protected them with an
  Origin-header check since v14, so they're a non-issue for this rule.
- **File-scoped, not route-scoped on purpose:** CSRF middleware is normally
  registered once per file (`app.use(...)` in Express), not repeated per
  route, so per-route detection would just miss it and always fire.
- **When it does not apply (and stays quiet):** CSRF needs a credential the browser attaches by itself,
  so the rule is skipped for (a) pure bearer-token/JWT APIs, (b) projects whose only session mechanism is a
  framework whose cookie is `SameSite=Lax` by default (Auth.js/NextAuth, Clerk, Supabase SSR, Better Auth,
  iron-session, Lucia) — a cross-site POST arrives without the cookie, and (c) projects whose `package.json`
  shows no authentication library at all (demos, public APIs). It also skips webhook / on-demand-revalidation
  endpoints and routes switched off by a `denyAll()`-style middleware. Cookie/session middleware the app
  configures itself (`express-session`, `cookie-parser`, `cookie-session`, ...) keeps the rule on. Measured
  effect: 25 of 25 CSRF findings on modern Next.js projects in the second validation round were noise.
  It also reads the project's own code: a `csrf`/`xsrf` mention in ANY source file (the middleware is usually
  registered once in an entry file, the routes live elsewhere) switches the rule off for the project, and so does an
  app that reads the `Authorization` header and never touches `req.cookies` / `req.session` (a session library that
  is installed but unused does not count). Apps whose only auth is the Firebase or Supabase client keep the user's
  token in the page, not in a cookie, and are skipped too.
- **Fixture-authoring gotcha (learned the hard way):** a comment describing
  *why* a route is vulnerable that happens to contain the word "CSRF"
  silently suppresses this rule on that exact file — the heuristic can't
  tell a real fix from a comment mentioning the bug by name. Both fixture
  apps' `transfer` routes hit this originally; see the comment in
  `examples/vulnerable-express-app/routes/transfer.js`.

Path traversal sinks cover the `fs` read/write/delete/list calls (`readFile`, `writeFile`, `createReadStream`,
`readdir`, `stat`, `rm`, `rename`, `copyFile`, `mkdir`, ...) and the file-serving calls `res.sendFile()` and
`res.download()`.

## `insecure-cors` (high) — pattern match

CORS that lets **any website** read what a logged-in user's browser fetches from your server. Browsers send cookies to
another origin only when the response says `Access-Control-Allow-Credentials: true` **and** names that origin. A server
that accepts every origin together with credentials turns every page a user visits into a client of their session:
it can call your API as them and read the answers.

Reported (high): `cors({ origin: true, credentials: true })`, an `origin` callback that tests nothing
(`(origin, cb) => cb(null, true)`), a catch-all regex (`/.*/`), `@fastify/cors` registered the same way, and headers
written by hand (`res.setHeader("Access-Control-Allow-Origin", req.headers.origin)` next to
`Access-Control-Allow-Credentials: true`, also as an object of headers in a Next.js `Response`).

Not reported: a named origin or a list, a callback that checks the origin against something, `origin: "*"` (browsers
refuse to combine it with credentials), and any permissive origin **without** credentials (the response carries
nothing personal). Wildcard CORS on a public API is a design choice, not a finding.

## `insecure-jwt` (critical / high / medium) — pattern match

Covers `jsonwebtoken` (including `import jwt`, `const { sign } = require(...)` and other aliases) and `jose`'s
`SignJWT`. Client components (`"use client"`) are skipped.

| Finding | Severity |
|---|---|
| `verify(..., { algorithms: [..., "none"] })` or `sign(..., { algorithm: "none" })`: tokens with no signature are accepted or issued | critical |
| `verify(..., { ignoreExpiration: true })`: a token that leaked once works for ever | high |
| `jwt.decode(x)` where `x` comes from the request (a header, a cookie, a body field, a `token` parameter) in a file that never calls `verify`: `decode` only reads the payload, anyone can write one | high |
| `jwt.sign({ ... }, secret)` with no `exp` in the payload and no `expiresIn` in the options; `new SignJWT(...)...sign(key)` with no `setExpirationTime` | medium |

The no-expiry check only fires when the payload and the options are written out in the call (a payload held in a
variable, a spread, or options in a variable are unknown, so they are skipped). `decode` of a token the **server**
holds (`decode(tokens.get(userId))`) is not reported. Weak and hard-coded signing secrets are `hardcoded-secret`'s job.

## `missing-rate-limit` (medium) — heuristic, project-scoped

A login or one-time-code endpoint that anyone can call as fast as they like: passwords and 6-digit codes are guessed by
scripts. Reported only when the app **checks the credential itself** (`bcrypt.compare`, `argon2.verify`, `compareSync`,
`comparePassword`, a TOTP check, a code compared with `===`, `timingSafeEqual`) in a route whose path looks like sign-in or
a code check (`/login`, `/signin`, `/auth`, `/session`, `/token`, `/otp`, `/2fa`, `/verify-code`, ...), in an Express route (the
handler is followed into its controller), a Next.js `route.ts`, a Server Action named like `login`, or an Auth.js
`Credentials({ authorize })` provider. Hosted sign-in (Auth.js OAuth providers, Clerk, Supabase Auth, Firebase Auth) is
rate limited by the provider and is not reported.

It stays quiet when the project shows rate limiting **anywhere**: a limiter package in `package.json`
(`express-rate-limit`, `rate-limiter-flexible`, `@upstash/ratelimit`, `@nestjs/throttler`, ...), or `rateLimit` / `limiter` /
`throttle` / `lockout` / `failedAttempts` / `status(429)` in any source file. One finding per file. A limit applied by a
gateway or CDN is invisible to a static scan: add `// security-hub-ignore missing-rate-limit` above the endpoint.

## `exposed-files` (critical / high) — file system, not source code

Files that must never be reachable from the internet but sit in a folder the web server hands out. Everything in
`public/` (Next.js, Vite, CRA, Nuxt, Astro, Gatsby, SvelteKit), `static/`, `www/`, `wwwroot/` and in any folder passed to
`express.static()` is served to every visitor as it is, at the same path.

| Found in a served folder | Severity |
|---|---|
| `.env` with values (not `.env.example` / `.sample` / `.template`), a private key (`*.pem` containing `PRIVATE KEY`, `id_rsa`, `.p12`, `.pfx`, `.jks`), a service-account file (`private_key` inside) | critical |
| A `.git` / `.svn` / `.hg` folder: the whole source code and every secret ever committed | critical |
| `express.static(".")` / `express.static(__dirname)` / `path.join(__dirname, "..")` that resolves to the project folder: `/.env`, `/package.json` and every source file can be downloaded | critical |
| A database file (`.sqlite`, `.db`), an SQL dump, a backup (`backup*.zip`, `dump*.gz`, `*.bak`), a credentials file (`credentials.json`, `.htpasswd`, `.npmrc` with a token) | high |

Never prints a secret: the message names the file and the URL it can be downloaded at. A file that git ignores is
skipped (Vercel, Netlify and GitHub Pages deploy from the repository, so an ignored file is not part of the deploy);
a `.git` folder is always reported. Confidence is high when `package.json` shows a framework that serves `public/`.

## `vulnerable-dependency` (critical / high / medium / low) — optional, `scan --audit`

Known vulnerabilities in the packages your project depends on, from npm's advisory database and OSV.dev. This is **the only feature
that uses the network**: `npm audit` sends the names and versions of your dependencies to the npm registry, so it runs
**only** when you pass `--audit`, never installs anything, and needs a `package-lock.json` (create one without installing:
`npm install --package-lock-only`). Without the flag the scan stays fully offline.

One finding per vulnerable **direct** dependency, placed on its line in `package.json`: the installed version, up to three
advisory titles, a link, and the fix (`npm install pkg@fixed`, marked when it is a major upgrade). The vulnerable packages
your dependencies pull in (transitive) are summed up in one finding with the worst severity, because listing hundreds of
them would bury the ones you can act on. npm's `moderate` is reported as `medium`. If npm cannot run (offline, no lock
file) you get a warning, never a clean bill of health. Not covered: advisories npm does not know, vulnerable code that
is vendored into your repository, and packages installed outside `package.json`.

**Other languages, from OSV.dev.** The same flag checks Go, Python, PHP, Rust, Ruby and Java dependencies against
[OSV.dev](https://osv.dev) (the open database behind GitHub's advisories); again only names, versions and ecosystems are sent.

| Ecosystem | Read from |
|---|---|
| Go | `go.mod` (`require`, indirect ones included) and the Go version from `toolchain go1.x.y` or `go 1.x.y` for standard-library advisories (`go 1.24` without a patch number is a language level, not a toolchain, and is not checked) |
| Python | `requirements*.txt` lines pinned with `==` (not `*dev*` / `*test*` files), `poetry.lock`, `uv.lock`, `Pipfile.lock` (default section) |
| PHP | `composer.lock` (`packages`, not `packages-dev`) |
| Rust / Ruby | `Cargo.lock` / `Gemfile.lock` |
| Java | `gradle.lockfile`; `pom.xml` (the parent, where Spring Boot's starter parent is checked as `spring-boot`, and dependencies with a version, `${properties}` resolved, test scope skipped); a **Spring Boot jar or war already built** in `target/` or `build/libs/`: every library inside it, from its `pom.properties` or, for libraries built without Maven (Spring Framework, Tomcat, Netty...), its file name |

The scanned folder and the folders up to three levels below it are read (a `backend/` next to a `frontend/`; never `node_modules`, `vendor`,
`target`, `build`, `.venv`), and `npm audit` runs in each folder that has a `package.json`. Requirements without `==` and a `pyproject.toml`
without a lock file are named in a warning: what gets installed there is not known, so it is not checked.

Maven has no lock file, and most versions in a Spring Boot project come from the parent: Tomcat, Jackson or Spring
Security are not in `pom.xml` at all. The built jar holds exactly what ships, so build it (`mvn package`) before
`--audit`; without one the scan says how many dependencies it could not see, and warns when the jar is older than
`pom.xml`. One finding per vulnerable package (the same advisory under several ids, `GHSA-...` / `CVE-...` / `GO-...`,
counts once), with the worst severity, the counts of critical and high advisories, up to three summaries, a link and the
lowest version that fixes all of them; advisories without a severity count as medium.

## Other frameworks: SvelteKit, Remix, Nuxt, tRPC, Hono

The data-flow rules start from "where does request data come from", and that differs per framework. All of these count as request input
for every data-flow rule (SQL injection, XSS, command injection, path traversal, SSRF, code injection, open redirect, ...):

| Framework | Request input |
|---|---|
| SvelteKit | `url.searchParams.get(...)`, `await request.json()` / `request.formData()`, `event.params.x`, and `params` destructured from the first argument of an exported `GET` / `POST` / `load` / form `actions` function |
| Remix / React Router | `params` and `request` of an exported `loader` / `action`, `new URL(request.url).searchParams.get(...)`, `await request.formData()` |
| Nuxt / Nitro (h3) | `getQuery(event)`, `readBody(event)`, `getRouterParam(event, "id")`, `getHeader(event, ...)`, `getCookie(event, ...)`, `readFormData(event)` |
| tRPC | `input` of a `.query(...)` / `.mutation(...)` resolver ({ input } or `opts.input`). It is the caller's even though a schema validated it: a validated string is still a string that can carry SQL. It is not used by the NoSQL rule (a schema-typed value cannot be an operator object) |
| Hono | `c.req.query()`, `c.req.param()`, `c.req.json()`, `c.req.header()`, `c.req.valid()` |

`request.headers.get(...)` of the incoming request is input in all of them (the headers of a `fetch` response are not).

**Access control** for the handlers of these frameworks reuses the two rules of the Server Actions section:

- `broken-access-control` (high): a handler that changes data and never checks who is calling. Handlers looked at: SvelteKit `+server`
  `POST`/`PUT`/`PATCH`/`DELETE` and form `actions`; a Remix `action`; a Nuxt `defineEventHandler` under `server/api` or `server/routes`;
  a tRPC `.mutation(...)` on a `publicProcedure` (a `protectedProcedure` is taken as checked by its name; a procedure with `.use(...)` is
  not judged).
- `idor` (high, low confidence): the caller is checked, but the record named by an id from the request is changed without the caller's id
  in the query or a comparison.

What counts as "checks the caller": `locals.user` / `locals.session`, `ctx.session` / `ctx.user`, `requireUserSession`, `getServerSession`,
`requireUserId`, `authenticator.isAuthenticated`, a 401 / redirect to a login page, any of the helpers named in the Server Actions section,
or a SvelteKit `hooks.server.ts` / Nuxt `server/middleware` file that stops anonymous requests for the whole project. Public-on-purpose
names (login, signup, contact, webhook, newsletter, ...) and Supabase calls through the caller's own cookie-bound client (Row Level Security
decides) are left alone. Role gates (`role === "admin"`) are not an ownership question and are not reported as `idor`.

**Prisma:** `prisma.$queryRawUnsafe(...)` and `$executeRawUnsafe(...)` are SQL sinks. `$queryRaw` / `$executeRaw` as a tagged template
(`$queryRaw\`... ${id}\``) bind their values and are not reported; called with a string built by hand they are.

## `sensitive-data-exposure` (high) — pattern match, Java

A Spring controller sends a database entity (`@Entity` / `@Document`) as it is, and the entity has a field such as `passwordHash`, `password`,
`salt`, `iin`, `ssn`, `cardNumber`, `apiKey` or `resetToken`: the return type (`User`, `List<User>`, `ResponseEntity<User>`) or
`ResponseEntity.ok(user)` / `Map.of("user", user)`.

- Not reported: a DTO, a field marked `@JsonIgnore` / `@JsonProperty(access = WRITE_ONLY)` or listed in `@JsonIgnoreProperties`.

## Java: access control in Spring controllers

Heuristics, reported with medium confidence. A check made in a filter, an interceptor or an aspect is not seen.

| Rule | Reported when |
|---|---|
| `idor` | a `@PathVariable` id goes to a repository or service call and nothing in the method, its annotations or the called helper looks at who is asking (Spring Security projects; admin and `/public` routes are left to other rules) |
| `broken-access-control` | an `/admin` route has no `@PreAuthorize` / `@Secured`, no role check in the method, and the security configuration has no `hasRole` rule for it |
| `mass-assignment` | `objectMapper.readerForUpdating(entity)`, `BeanUtils.copyProperties(body, entity)` or saving an `@RequestBody` entity |
| `missing-rate-limit` | a POST sign-in route checks a password and no limiter or failed-attempt counter appears in the project |
| `missing-security-headers` | `headers(h -> h.disable())` |
| `debug-endpoint` | the H2 console under `permitAll()`, or `spring.h2.console.settings.web-allow-others=true` |
| `debug-mode` | `server.error.include-stacktrace=always` in `application.properties` / `.yml` (development profiles are skipped) |

## `mass-assignment` (medium) — pattern match

The WHOLE request body (`req.body`, `await request.json()`, `readBody(event)`, a variable holding one, `{ ...body }`, `Object.fromEntries(formData)`)
is passed to a database write: `Model.create(...)`, `prisma.x.update({ data: body })`, `new Model(body)`, `Object.assign(record, body)`,
`.findByIdAndUpdate(id, body)`, `supabase.from(...).update(body)`, Drizzle `.values(body)`. Anything the caller adds is written too:
`role: "admin"`, `isAdmin`, `balance`, `price`, `ownerId`, `emailVerified`.

- Not reported: picked fields (`const { name, email } = req.body`), a value that went through `schema.parse` / `.validate` / `pick` / `omit`,
  a function that `delete`s fields from the body first, a body used only in a `where` filter.
- Medium because it is only a hole when the model has a field the caller must not set, which the scanner cannot see.

## `prototype-pollution` (high) — taint-based

Request data reaches a deep merge (`_.merge`, `_.defaultsDeep`, `_.set` with a request-controlled path, `deepmerge(...)`, `$.extend(true, ...)`)
or is the key of a nested assignment (`target[req.body.a][req.body.b] = v`). A body of `{"__proto__": {"isAdmin": true}}` then adds `isAdmin` to
every object in the process.

- A bare `merge(...)` counts only when the file imports lodash / deepmerge / a similar library: a project's own `merge` helper is not flagged.
- `Object.assign` and spread are shallow and cannot pollute (they belong to `mass-assignment`).
- Also found through helpers in other files, like every data-flow rule.

## `webhook-signature` (high) — pattern match

A handler that acts on a payment provider's event names (Stripe `checkout.session.completed`, `payment_intent.succeeded`, `invoice.paid`,
`customer.subscription.*`; Lemon Squeezy `order_created`, `subscription_created`; Paddle `transaction.completed`) and shows no sign of verifying
the caller: no `constructEvent`, signature header, `svix`, HMAC / `timingSafeEqual` or a function with "verify" in its name (which may live in
another file). The URL of a webhook is public; without the check anyone can post `checkout.session.completed` and get a paid plan for free.
Comments are ignored (a "TODO: check the signature" is not a check); a file that only lists event names, with no handler in it, is not reported.

## `insecure-token-storage` (medium) — pattern match

A credential kept where any script can read it: `localStorage.setItem("token", ...)` (also `sessionStorage`, `localStorage.token = ...`,
`localStorage["jwt"] = ...`), `document.cookie = "token=..."` and `Cookies.set("token", ...)` (a cookie written from JavaScript cannot be HttpOnly).
Keys count when they name a credential (`token`, `jwt`, `bearer`, `secret`, `session_id`, `api_key`, `password`). UI state (`theme`, `authMode`), CSRF
tokens and flags (`hasToken`) do not. The fix is a server-set cookie with `HttpOnly`, `Secure` and `SameSite`.

## `weak-crypto` (high / medium) — pattern match

What an assistant gets wrong most often with the standard library. No data flow is needed to see it; each case is reported at the call.

| Case | JavaScript | Python | PHP | Severity |
|---|---|---|---|---|
| A password hashed with MD5 / SHA-1 (the call's argument or the function's name says "password") | `createHash("md5").update(password)` | `hashlib.md5(password...)`, `hashlib.new("sha1", ...)` | `md5($password)`, `sha1(...)`, `hash("md5", ...)` | high |
| A token, reset code, OTP, nonce or session id from a predictable generator (the variable or function name says so) | `Math.random()` | the `random` module | `rand()`, `mt_rand()`, `uniqid()` | medium |
| bcrypt with a cost below 10 | `bcrypt.hash(p, 4)`, `genSalt(8)` | `bcrypt.gensalt(rounds=4)` | `password_hash($p, PASSWORD_BCRYPT, ["cost" => 4])` | medium |
| A broken cipher mode or cipher | `aes-128-ecb`, `des-*`, `rc4`, `createCipher` | `AES.MODE_ECB`, `DES.new`, `ARC4.new` | `openssl_encrypt(..., "aes-128-ecb")`, `mcrypt_*` | medium |
| Django lists a fast hasher FIRST in `PASSWORD_HASHERS` | | MD5 / SHA-1 / crypt / unsalted | | high |

**Left alone:** MD5 / SHA-1 as a checksum or ETag (the data is not a password); SHA-256 over a password is not this rule (fast, but not broken); `Math.random()` for a colour, a delay, a shuffle or a demo value;
`secrets` / `crypto.randomBytes` / `random_bytes`; a weak hasher listed after a strong one (it exists to verify and upgrade old hashes); settings inside `if "test" in sys.argv:` and in `settings/dev.py` / `test.py`;
tests and `e2e` files.

## `insecure-cookie` (medium) — pattern match

A session or login cookie that scripts can read (no `HttpOnly`: one XSS hole or one bad npm package then hands over the account) or that also travels over plain HTTP (`secure: false`).
Only cookies whose name says they carry the login (`token`, `session`, `sid`, `auth`, `jwt`, `access`, `refresh`, `login`, `remember`) are judged; `theme`, `lang` or a CSRF cookie meant for scripts are not.

- **JavaScript:** `session({ cookie: { httpOnly: false } })`, `cookie: { secure: false }`, `cookieSession({ httpOnly: false })`; `res.cookie("token", v)` without `{ httpOnly: true }`
  (options kept in a variable are not seen). A `secure: false` outside a cookie (a mail transport, a dev-server proxy) is not this rule.
- **Python:** `set_cookie("session_token", v)` without `httponly=True`; `SESSION_COOKIE_SECURE = False`, `SESSION_COOKIE_HTTPONLY = False`, `CSRF_COOKIE_SECURE = False` (also `app.config["SESSION_COOKIE_SECURE"]`), not in development or test settings.
- **PHP:** `setcookie("auth_token", $v)` without the `httponly` argument or option; `ini_set("session.cookie_httponly", 0)`.

## `tls-verification` (high) — pattern match

HTTPS that accepts anyone's certificate: anyone between the app and the server can read and change the traffic.

- **JavaScript:** `rejectUnauthorized: false`, `strictSSL: false`, `process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"`.
- **Python:** `verify=False` on `requests` / `httpx` / `aiohttp` / a session (not `jwt.decode(verify=False)`, which is `insecure-jwt`), `ssl._create_unverified_context()`, `verify_mode = ssl.CERT_NONE`, `check_hostname = False`.
- **PHP:** `curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false)` (and `VERIFYHOST` 0), `["verify" => false]` (Guzzle), `verify_peer` / `verify_peer_name` `=> false` in a stream context.

**Left alone / softened:** a JavaScript function that only looks at the certificate (`tls.connect` + `getPeerCertificate()`, nothing written, e.g. an expiry monitor); in PHP and Python a function named like a connection test
(`testConnection`, `checkCertificate`, `probe`) is still reported, with **low** confidence.

## `regex-injection` (medium) — taint-based

Request data that becomes the pattern: `new RegExp(req.query.q)`, `re.search(q, text)`, `preg_match($_GET["q"], $text)`. A crafted pattern such as `(a+)+$` makes the match take minutes and freezes the server (ReDoS); `.*` matches every record.
Cleaned by escaping (`escapeRegExp`, `re.escape`, `preg_quote`). The request data as the *subject* of a fixed pattern is fine.


## `debug-endpoint` (high) — pattern match

A route or a call that hands the inside of the server to whoever asks: the development helper that was added "to see what is going on" and never removed.

- **The whole environment in a response** (high, medium confidence): `res.json(process.env)`, `NextResponse.json({ env: process.env })`, `jsonify(dict(os.environ))`, `return str(os.environ)`,
  `jsonify(app.config)` (the Flask config holds `SECRET_KEY`), `print_r($_ENV)`, `var_dump($_SERVER)`, `json_encode(getenv())`. One variable (`process.env.NODE_ENV`, `os.environ.get("MODE")`) is not this rule.
- **`phpinfo()`** (high; low confidence when the file talks about a login): the whole PHP configuration. Not reported in a script that checks `php_sapi_name()` (command line).
- **A debugging route with no login check** (medium, low confidence): `/debug`, `/_debug`, `/heapdump`, `/phpinfo`, `/actuator/env`, `/server-status` in Express and Flask/FastAPI, when the route and its handler mention
  no login, role or token and are not registered inside an `if (NODE_ENV !== "production")` / `if app.debug:`.
- **GraphQL introspection / GraphiQL / Playground** (low, low confidence): `new ApolloServer({ introspection: true })`, `graphqlHTTP({ graphiql: true })` with no `NODE_ENV` condition.

## `insecure-ci-workflow` (critical / high / medium / low) — GitHub Actions workflows

The workflows in `.github/workflows/` of the scanned folder are read line by line. What is reported:

| Pattern | Severity |
|---|---|
| **Script injection**: `${{ github.event.pull_request.title }}`, `...body`, `github.head_ref`, issue / comment / review / discussion text, commit messages, `workflow_run` branch names inside `run:` or an `actions/github-script` `script:`. Whoever opens the issue or pull request chooses that text, and it is pasted into the script before it runs | critical on `pull_request_target`, `workflow_run`, `issue_comment`, `issues`, `discussion` (they run with your secrets and a write token); high otherwise |
| **Pwn request**: `pull_request_target` or `workflow_run` plus `actions/checkout` with `ref:` set to the pull request's head: the stranger's code then runs with your secrets (`npm install` alone runs its scripts) | critical (confidence medium: a job guarded by a label check is still reported) |
| `permissions: write-all` | medium |
| A third-party action on a branch (`@main`, `@master`) / on a tag; `actions/*` and `github/*`, local actions and full commit SHAs are fine | medium / low |
| `curl ... \| sh` (or `wget`, `bash`) in `run:` | medium |
| `continue-on-error: true` on a security check (Semgrep, Trivy, CodeQL, ZAP, Snyk, gitleaks, `npm audit`, security-hub...) | low |

Not reported: expressions in `if:`, `env:` and `with:` (passing text through `env:` is the fix), `inputs.*` (only people with write
access can set them), `github.sha` and other values nobody outside chooses. Not checked: reusable workflows called from other
repositories, and composite actions in `.github/actions/`.

## `insecure-container` (medium / low) — Dockerfiles

`Dockerfile`, `Containerfile`, `Dockerfile.prod`, `api.Dockerfile`...; development variants (`Dockerfile.dev`, `.test`, `.ci`,
`.devcontainer`) are skipped.

| Pattern | Severity |
|---|---|
| The final stage runs as root: no `USER` instruction (unless the base image is a `nonroot` / distroless / Chainguard one), or `USER root` / `USER 0` last | medium |
| A base image with no tag or `:latest` (`@sha256:` digests, `scratch`, earlier build stages and `${ARG}` images are fine) | low |
| `RUN curl ... \| sh` | low |

A secret written into `ENV` or `ARG` (`ENV JWT_SECRET=...`) is reported as `hardcoded-secret` (high): every layer can be read by
whoever pulls the image (`docker history`). Values taken from a build argument (`ENV JWT_SECRET=${JWT_SECRET}`) are not reported.

## `missing-security-headers` (low) — project-wide

A web app that serves pages (`res.render`, `render_template`, `express.static`, `HTMLResponse`, `StaticFiles`) and never sets Content-Security-Policy, X-Content-Type-Options, X-Frame-Options or Strict-Transport-Security.
One finding per project, on the line that creates the app (`express()`, `Flask(__name__)`, `FastAPI()`, `fastify()`, `new Koa()`). **Low severity, low confidence**: a reverse proxy or CDN may set them, and the scanner cannot see that.

**Left alone:** any use of helmet / Flask-Talisman / secure-headers, a hand-written `setHeader("X-Frame-Options", ...)`, a header in `vercel.json`, `netlify.toml`, `_headers`, an nginx / Caddy / `.htaccess` file; a pure JSON API (no pages);
Django (its SecurityMiddleware is on by default); a single-file scan (no view of the project). Silence it with `// security-hub-ignore missing-security-headers -- the proxy sets them` on the line above `express()`, or in `.security-hub.json`.

## Go

Go (`.go`; `_test.go` files and `vendor/` are skipped) is read by its own analyzer (`packages/scanner/src/go`, new in 0.10.0) and reported under the
same rule ids, so `security-hub-ignore`, `.security-hub.json`, the baseline and the score work as for the other languages. The grammar
(`tree-sitter-go`) is an **optional package** like the Python and PHP ones.

**Where the caller's text comes from.** A function that takes the request or a framework context is looked at: `*http.Request` (`r.URL.Query().Get`,
`r.FormValue`, `r.PostFormValue`, `r.Form[...]`, `r.Header.Get`, `r.Cookie`, `r.URL.Path`, `r.Body`), gin `*gin.Context` (`Query`, `Param`, `PostForm`,
`GetHeader`, `FormFile`, `ShouldBindJSON(&x)`...), echo `echo.Context` (`QueryParam`, `Param`, `FormValue`, `Bind(&x)`), fiber `*fiber.Ctx` (`Query`, `Params`,
`FormValue`, `BodyParser(&x)`), fasthttp, chi (`chi.URLParam`), gorilla/mux (`mux.Vars`), httprouter (`ps.ByName`). Handlers written inline
(`http.HandleFunc("/x", func(w, r) {...})`) are read as functions of their own.

**How it is followed.** Statements in the order they run, one function at a time: `:=`, `=`, `var`, `range`, `+`, `fmt.Sprintf`, `strings.*`
conversions, fields and indexes of a tainted value, `json.NewDecoder(r.Body).Decode(&x)` and `c.ShouldBindJSON(&x)` (the variable becomes the caller's).
What stops it: `strconv.Atoi` and friends, `filepath.Base`, `url.QueryEscape`, `html.EscapeString`, `uuid.Parse`, a number conversion, a reassignment to
something clean. A struct literal (`&User{Name: x}`) is not text: a GORM condition built from one is a parameterised lookup. **Helpers** in other files
(`repo.FindUser(name)`) are followed up to three calls deep when the function's name is unambiguous in the project (a name two functions share, and
very common ones such as `Get` or `Close`, are not guessed); the finding is reported at the call in the handler.

| Rule | What is reported |
|---|---|
| `sql-injection` | `db.Query` / `Exec` / `QueryRow` (and `...Context`), sqlx `Get` / `Select`, GORM `Where` / `Order` / `Raw` / `Exec` / `Having` / `Joins` handed text built from the request (`+`, `fmt.Sprintf`). A `?` / `$1` placeholder with the value passed separately is fine; so are a prepared statement's arguments. |
| `command-injection` | `exec.Command("sh", "-c", x)`, `exec.Command(x)` (the program from the request). A fixed program with the value as one argument is not reported. |
| `path-traversal` | `os.Open` / `ReadFile` / `WriteFile` / `Create` / `Remove` / `Stat`, `http.ServeFile`, gin `c.File` / `c.SaveUploadedFile` (the upload's `file.Filename`). Not reported when the function takes `filepath.Base`, checks `..`, or uses `securejoin` / `filepath.Rel` / `os.OpenRoot`. |
| `ssrf` | `http.Get` / `Post` / `NewRequest`, `client.Get` ... with a URL from the request. A fixed host (`"https://api.example.com/" + id`) is a path choice only, and a value from the request line (`r.RequestURI`, `r.URL.Path`) starts with `/`, so it cannot choose the server. |
| `open-redirect` | `http.Redirect`, gin / echo / fiber `c.Redirect`, `Header().Set("Location", ...)`: reported when the caller controls the START of the address (the code's own prefix `"/items/" + id` or `baseURL + path` makes it safe). Quiet when the function compares the target with a list (`Trusted...`, `allowed...`). Low confidence for values taken from the request line. |
| `xss` | `fmt.Fprintf(w, ...)` / `w.Write` / `io.WriteString` / echo `c.HTML` / gin `c.Data(..., "text/html", ...)` with the caller's text, and `template.HTML(x)` / `template.JS(x)` conversions. Quiet when the function sets a JSON / plain-text Content-Type. |
| `code-injection` | `template.New(...).Parse(x)` (the template itself from the request), an embedded interpreter's `RunString(x)`. |
| `insecure-cors` | `Header().Set("Access-Control-Allow-Origin", <the Origin header>)` (low confidence unless the function also allows credentials); `cors.Config{AllowAllOrigins: true, AllowCredentials: true}`. |
| `weak-crypto` | `md5` / `sha1` over a password (or inside `hashPassword`), `des` / `rc4` ciphers, `bcrypt.GenerateFromPassword` with cost below 10, `math/rand` for a token / secret / code. |
| `tls-verification` | `tls.Config{InsecureSkipVerify: true}` and `cfg.InsecureSkipVerify = true` (low confidence inside an `if skip...` option or a function named like a connectivity check). |
| `insecure-cookie` | `http.Cookie{Name: "session"...}` / fiber `Cookie` without `HttpOnly: true` (or `Secure: false`), gin `c.SetCookie(..., secure=false, httpOnly=false)`, gorilla `sessions.Options{HttpOnly: false}`. A cookie that is sent (`req.AddCookie`) or cleared (empty value) is not reported. |
| `insecure-jwt` | `jwt.ParseUnverified`. |
| `debug-endpoint` / `debug-mode` | `import _ "net/http/pprof"` (low confidence), echo `e.Debug = true`. |
| `hardcoded-secret` | Known key formats, and a string assigned to a secret-looking name (`var jwtSecret = []byte("...")`, `Password: "..."`). Not reported: comments, example URLs with `user:pass`, the NAME of an environment variable. |

**Not covered (yet):** stored XSS through `html/template`, values stored in a struct field and read in another function, interface calls with
several implementations, `regexp` (Go's engine has no catastrophic backtracking), mass assignment, `gorm` struct conditions, `unsafe`.

## Java

Java (`.java`; `src/test`, `*Test.java`, `target/`, `build/` are skipped) is read by its own analyzer (`packages/scanner/src/java`, new in 0.11.0) and reported under the same
rule ids, so `security-hub-ignore`, `.security-hub.json`, the baseline and the score work as for the other languages. The grammar (`tree-sitter-java`) is an **optional package**.

**Where the caller's text comes from.** A method that takes the request, or values the framework fills from it, is looked at: `HttpServletRequest` (`getParameter`, `getHeader`, `getCookies`,
`getQueryString`, `getRequestURI`, `getInputStream`, `getPart`), Spring MVC / WebFlux (`@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`, `@ModelAttribute`, and a plain
`String` / DTO parameter of a `@GetMapping` / `@PostMapping` method), JAX-RS (`@QueryParam`, `@PathParam`, `@FormParam`...), Micronaut (`@QueryValue`, `@Body`), Spark and Javalin lambdas
(`(req, res) -> ...`, `ctx -> ...`), and a wrapper built around the request (`new RequestWrapper(request)`). A number, a boolean, a UUID or a date parameter cannot carry text and is not followed.

**How it is followed.** Statements in the order they run, one method at a time: assignments, `+`, `String.format`, `StringBuilder.append`, string methods, getters of a tainted object, casts,
ternaries, `new File(x)`, `Paths.get(x)`, JSON mapping (`objectMapper.readValue(body, Dto.class)`), `for (x : tainted)`. What stops it: `Integer.parseInt`, `UUID.fromString`, `HtmlUtils.htmlEscape`,
`FilenameUtils.getName`, a reassignment to something clean (not inside a branch: after `switch` / `if` the name may hold either value). **Helpers** are followed in both directions: a value handed to a
method of the project that builds the query (`users.findByEmail(name)`: the only method of that name and argument count in the project, or one of the same file), and the value a helper returns
(`String bar = helper(request, param)`), up to three calls deep. A name two methods share (an interface and its implementations count once: the interface method has no body) is not guessed.

| Rule | What is reported |
|---|---|
| `sql-injection` | `Statement.executeQuery` / `execute` / `executeUpdate`, `Connection.prepareStatement` / `prepareCall`, `JdbcTemplate.query...` / `update`, `EntityManager.createNativeQuery` / `createQuery`, Hibernate `createSQLQuery`, jOOQ `fetch(String)` with text built from the request. A `?` placeholder with the value passed separately is fine. |
| `command-injection` | `Runtime.exec(String)` with the request in the string, `new ProcessBuilder("sh", "-c", x)`, a program or list taken from the request. A fixed program with the value as one argument is not reported. |
| `path-traversal` | `new File(x)` / `FileInputStream` / `FileWriter`, `Files.read...` / `write` / `copy`, `getResourceAsStream`, `getRequestDispatcher`, `MultipartFile.transferTo`. Not reported when the method takes `FilenameUtils.getName`, `getFileName()`, a `normalize()` + `startsWith` check or `getCanonicalPath`. |
| `ssrf` | `new URL(x)` in a method that opens a connection, `new HttpGet(x)`, `URI.create`, `RestTemplate.getForObject` / `exchange`, `WebClient.uri`, `Jsoup.connect`, OkHttp `Request.Builder().url`. A fixed host (`"https://api.example.com/" + id`) is a path choice only; a value from the request line (`getRequestURI`) cannot choose the host. `redisTemplate` / `jdbcTemplate` are not HTTP clients. |
| `open-redirect` | `response.sendRedirect`, `"redirect:" + x`, `new RedirectView(x)` / `ModelAndView("redirect:" + x)`, `setHeader("Location", x)`: reported when the caller controls the START of the address. Quiet after a check against a host list or `trusted...` / `allowed...`. |
| `xss` | `response.getWriter().println(x)` / `out.print(x)`, a `@RestController` / `@ResponseBody` method that returns HTML text built from the request (`"<h1>" + name`). Quiet when the content type is JSON / plain text. |
| `insecure-deserialization` | `new ObjectInputStream(request.getInputStream())`, `XMLDecoder`, SnakeYAML `new Yaml().load(x)`, `XStream.fromXML(x)`; Jackson `enableDefaultTyping()` / `activateDefaultTyping()` (low confidence outside web code). |
| `code-injection` | SpEL `parseExpression(x)`, OGNL / MVEL / Groovy / `ScriptEngine.eval(x)`, `Class.forName(x)` (low confidence), a Velocity template from a string. |
| `xxe` | `DocumentBuilderFactory` / `SAXParserFactory` / `XMLInputFactory` / `TransformerFactory.newInstance()` in a file that never disables DTDs or external entities (low confidence outside web code). |
| `csrf` / `broken-access-control` / `insecure-cors` | Spring Security: `csrf().disable()` (low confidence when the app is `STATELESS`), `anyRequest().permitAll()` (low confidence); CORS `allowedOrigins("*")` with `allowCredentials(true)`; the request's Origin copied into `Access-Control-Allow-Origin`. |
| `weak-crypto` | `MessageDigest.getInstance("MD5" / "SHA-1")` in code that handles passwords, `Cipher.getInstance("DES" / "RC4" / "AES" (ECB) / "AES/ECB/...")`, `BCryptPasswordEncoder(4)`, `java.util.Random` / `Math.random` for a token. |
| `tls-verification` | `NoopHostnameVerifier.INSTANCE`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `TrustAllStrategy` / `TrustSelfSignedStrategy`, a `checkServerTrusted()` with an empty body. |
| `insecure-cookie` / `insecure-jwt` | `new Cookie("session", v)` without `setHttpOnly(true)`, `ResponseCookie.from(...)` without `.httpOnly(true)`; `parseClaimsJwt`, `JWT.decode`, `SignatureAlgorithm.NONE`. |
| `hardcoded-secret` | Known key formats, a string assigned to a secret-looking name, a key written in `Algorithm.HMAC256("...")` / `signWith` / `SecretKeySpec`. Not reported: comments, example URLs with `user:pass`, the NAME of an environment variable, `${property}` references. |

**Not covered (yet):** JSP / Thymeleaf templates (stored and template XSS), MyBatis `${}` in XML mappers, Spring Data `@Query` strings, values stored in a field and read in another method, calls through an
interface with several implementations, `application.properties` / `application.yml` settings (actuator exposure, `spring.h2.console`).

## Python and PHP

Python (`.py`: Flask, FastAPI, Django) and PHP (`.php`: plain scripts, Laravel, Symfony) are read by their own analyzers (`packages/scanner/src/python`,
`.../php`) and reported under the same rule ids, so `security-hub-ignore`, `.security-hub.json`, the baseline and the score work as for JavaScript.
The tree-sitter grammars are **optional packages**: when one is missing the files are listed with a note, never skipped silently.

**How data is followed.** One function at a time (the top level of a PHP script is a scope too), statements in the order they run: a variable
that is assigned something built from request data holds request data from then on; assigned something clean, it does not. What carries a value
on: f-strings, `+` / `.` / `%`, `.format()`, `.join()`, string methods, subscripts and attributes of a tainted object, `str()`, `sprintf`, `trim`...
What stops it: a call that cleans (Python `int()`, `escape()`, `quote()`, `secure_filename()`; PHP `(int)`, `intval`, `htmlspecialchars`, `escapeshellarg`,
`mysqli_real_escape_string`, `basename`...) and a bound parameter (`cursor.execute("... %s", (v,))`, `$stmt->execute([$v])`: the value is not in the SQL
text). An unknown function is not followed.

**Across files.** A call that is handed the caller's value is followed into the project's own code, up to three calls deep, and the finding is reported at the
call with the place the value ends up ("... reaches the vulnerable call at app/db.py:8 (via report_for -> run_report)"). Python: `from .db import f`, `import app.db as d` then
`d.f()`, `from . import db`, `Class.method()` and the methods of classes the file imports (matched by name when exactly one matches). PHP: a plain function (one global
namespace: the one project function of that name), `Class::method()`, `$this->method()`, and `$object->method()` among the classes the file mentions (`use`, `new`, a type
hint, a promoted constructor property). The project's `.php` files are read once for names (no parse); a file is parsed only when a call leads to it.

**Checks clear the value.** Inside the branch a check guards, and after a failed check that stops the function (`return`, `raise`, `abort()`, `exit`, `die`, `throw`), the
checked name is not the caller's text: Python `x.isdigit()` / `isalnum()`, `x in COLLECTION`, `x == "literal"`, `re.fullmatch(...)`, an anchored `re.match`,
`isinstance(x, int)`, a function named `is_valid*` / `validate*` / `is_safe*`; PHP `is_numeric`, `ctype_*`, `in_array`, `filter_var(..., FILTER_VALIDATE_*)`, `preg_match` anchored at both
ends, `=== "literal"`. `a and b` checks both; `a or b` checks nothing. A check that does not say what the value IS (`startswith`, `strlen`, `array_key_exists`) does not clear it.

**Templates.** A value handed to a template (`render_template("page.html", name=v)`, `render(request, "page.html", {"name": v})`, Laravel `view("page", ["name" => $v])` / `compact()` / `->with()`) is
looked up in the project's `templates` / `resources/views` folder; it is cross-site scripting when the template prints that variable unescaped: `{{ name|safe }}`, `{{ name }}` inside
`{% autoescape off %}`, Blade `{!! $name !!}` (not when it is wrapped in `e()`, `htmlspecialchars`, `strip_tags` there), Twig `{{ name|raw }}` (Symfony `$this->render("page.html.twig", [...])`). The templates a template extends or includes are read too (`{% extends %}`, `{% include %}`, `{% embed %}`, `@extends`, `@include`, `@component`; up to 12 files), so a `|safe` in the layout or in a partial counts. A template that is not found is not guessed.

| | Request input |
|---|---|
| Flask | `request.args`, `.form`, `.values`, `.json`, `.get_json()`, `.data`, `.cookies`, `.headers`, `.files`; the parameters of an `@app.route` / `@app.get` view (text, unless a converter such as `<int:id>` makes it a number) |
| FastAPI | the parameters of a path operation (path, query and body values); a parameter typed `int`, `float`, `bool`, `UUID`, a date (also `Optional[...]`, `List[...]`) is converted by the framework and is not input; `Depends(...)` and `Request` are not input |
| Django | `request.GET`, `.POST`, `.body`, `.COOKIES`, `.META`, `.FILES`, DRF `.data` / `.query_params`; the URL captures that come after `request` in a view |
| PHP | `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER` (only the keys a caller writes: `HTTP_*`, `REQUEST_URI`, `QUERY_STRING`, `PATH_INFO`), `php://input`, Laravel `$request->input() / get() / all() / only() / route()`; the parameters of a public controller method (not `int`-typed ones, not `Request` objects) |

| Rule | Python | PHP |
|---|---|---|
| `sql-injection` | `cursor.execute` / `executemany` / `executescript`, `Model.objects.raw`, `.extra`, `pandas.read_sql`, SQLAlchemy `session.execute(text(...))` with a built string | `mysqli_query`, `mysql_query`, `pg_query`, `->query` / `->exec` / `->prepare`, `DB::select / statement / raw / unprepared`, `whereRaw` / `selectRaw` / `orderByRaw` with a built string |
| `command-injection` | `os.system`, `os.popen`, `subprocess.*` with `shell=True`, `asyncio.create_subprocess_shell` | `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, backticks |
| `code-injection` | `eval`, `exec`, `compile`; request data as a template: `render_template_string`, `jinja2.Template`, `from_string` (server-side template injection) | `eval`, `assert`, `call_user_func`, `create_function`; `include` / `require` of a request-built path (file inclusion); `extract()` of request data |
| `insecure-deserialization` | `pickle.load(s)`, `marshal`, `dill`, `yaml.load` without a safe loader, `yaml.unsafe_load`, `shelve` | `unserialize` |
| `path-traversal` | `open`, `send_file`, `FileResponse`, `os.remove / listdir / ...`, `shutil.*`, `Path(x).read_text()` | `file_get_contents`, `fopen`, `readfile`, `file_put_contents`, `unlink`, `move_uploaded_file`, `copy`... |
| `ssrf` | `requests`, `httpx`, `urllib`, `aiohttp` (a URL whose scheme and host are written in the code is fine) | `curl_init`, `CURLOPT_URL`, Guzzle / `Http::get`, `fsockopen`, `get_headers` |
| `open-redirect` | `redirect`, `HttpResponseRedirect`, `RedirectResponse` (not when `url_has_allowed_host_and_scheme` or similar is used) | `header("Location: ...")`, `redirect()`, `Redirect::to` |
| `xss` | a returned HTML string in a view (Flask sends it as HTML), `HttpResponse`, `HTMLResponse`, `make_response`, `Markup`, `mark_safe` | `echo`, `print`, `<?= ?>` |
| `mass-assignment` | `Model.objects.create(**request.POST.dict())`, `User(**request.json)`, `.update(request.json)`, `insert_one(request.get_json())` (not when a form's `cleaned_data` / a serializer's `validated_data` / a schema's `.load()` is used) | `Model::create($request->all())`, `->fill`, `->update`, `firstOrCreate`... |
| `insecure-jwt` | `jwt.decode(..., verify=False)`, `verify_signature: False`, the `none` algorithm | `JWT::decode(..., ['none'])`, a payload read by `explode('.', $token)` and `base64_decode` |
| `csrf` | `@csrf_exempt` | `$except = ['*']`, `validateCsrfTokens(except: ['*'])`, `withoutMiddleware(VerifyCsrfToken)`, a Blade `<form method="post">` without `@csrf` (a form that includes a partial is not judged) |
| `debug-mode` | `app.run(debug=True)`, `DEBUG = True` (not when read from the environment) | `ini_set("display_errors", 1)`, `phpinfo()` |
| `hardcoded-secret` | provider token formats, `SECRET_KEY = "..."`, `password="..."`, dictionary entries | the same, `define("DB_PASSWORD", "...")`, array entries, properties |

**Shared variables.** A PHP script that `include`s / `requires` another one gets the variables the other leaves holding the caller's text (how DVWA builds its pages: `low.php` sets `$html`, `index.php` prints it). The path may be spelled out (`include 'lib/params.php'`) or built (`"source/{$level}.php"`): every file that fits the part the code spells out is read (up to 12), two includes deep. A write to one key of an array (`$page['body'] .= $x`) puts the text into the array. A route placeholder that is one URL segment (Flask `<name>`, FastAPI `{name}`) cannot carry a `/`, so it is not path traversal. Django views are judged by the project's `urls.py`: `<int:pk>`, `<slug:s>`, `<uuid:u>` and `(?P<id>d+)` / `(?P<s>[-w]+)` carry nothing of the caller's text, `<name>` / `<str:name>` / `(?P<n>[^/]+)` is one segment, `<path:p>` and other patterns are any text (a view no route names keeps that default).

**Known limits.** A value is followed through calls to the project's own functions, not through `flask.g`, class attributes, or values stored in dictionaries or sessions; a validation inside a helper function that returns a boolean is only understood by its name; a decorator that
transforms the arguments is not understood; Django's ORM (`filter`, `get`) is treated as safe because it parameterizes (a `**kwargs` expansion
from request data is not examined); Python's `str.format` in an SQL string is reported, `sql.SQL(...).format(sql.Identifier(x))` (psycopg2) is not
recognised as safe and is reported; a variable renamed on the way into an include (`{% include 'x.html' with a=b %}`, `@include('x', ['a' => $b])`) is not followed. Test files (`test_*.py`,
`*_test.py`, `conftest.py`, `*Test.php`) and `venv` / `site-packages` / `vendor` are skipped like JavaScript tests and `node_modules`.

## `ssrf` (high)

- **Sinks:** `fetch(url)`, `request(url)`, `got(url)`, and
  `axios`/`http`/`https` client methods (`.get`, `.post`, `.put`, `.delete`,
  `.patch`, `.head`, `.request`).
- **Known gap:** doesn't distinguish the URL argument from other arguments
  (e.g. request body/headers) — taint anywhere in the call's arguments is
  flagged, same simplification as the other taint rules.

## `idor` (high) — heuristic, route-scoped

- **Express:** flags `app`/`router` routes whose path has an id-like param
  (`:id`, `:userId`, `:accountId`, `:orderId`, ...) when the handler has
  **no** reference to `req.user`, `req.session`, `req.auth`, or
  `req.currentUser` anywhere in it — nor a helper whose NAME shows an ownership check
  (`verifyCurrentUserHasAccessToPost(id)`, `checkOwnership`, `security.appendUserId()`), nor a deny-everything
  middleware (`security.denyAll()`). Skipped entirely for projects with no authentication library (there is no
  per-user data to reach through someone else's id) and for Next.js handlers that take no arguments.
  The check follows the handler: a route registered as `UserController.getUser` is looked up in the controller's
  file, and a helper it calls (`const access = await authorize(id)`, two levels deep) counts when it looks at the
  session or the user. A route behind an explicit role check (`checkRole(['Admin'])`, `authorize('ADMIN')`,
  `requireAdmin`) is skipped: which roles may see every record of a table is the developer's design, not something
  the code shows.
- **Next.js App Router:** the id-like segment comes from the route's *file
  path* instead of a string (`app/api/accounts/[accountId]/route.ts`), so
  each exported `GET`/`POST`/`PUT`/`DELETE`/`PATCH` handler in the file is
  checked independently. A catch-all segment (`[...slug]`) is never treated
  as id-like — it's structurally a path, not a single record selector.
  Ownership-check evidence is broader than Express here too: NextAuth's
  `getServerSession`/`auth()`, Clerk's `currentUser()`, or any
  `session.user`/`session?.user` access, on top of the Express patterns.
- **Doesn't distinguish predictable vs. unpredictable (GUID) ids** — both
  get flagged identically, because the underlying bug (no per-object
  authorization check) is the same either way; an unguessable id only makes
  the attack slower to find manually, not impossible.
- **False positives:** routes that look up shared/public resources by id
  (e.g. `/api/products/:id`) don't need an ownership check and will still be
  flagged — this rule can't tell "belongs to a user" apart from "public data".

## `broken-access-control` (critical) — heuristic, route-scoped

- **Express:** flags `app`/`router` routes whose path looks privileged
  (`/admin`, `/internal`, `/manage`, `/management`, `/dashboard`, `/debug`,
  `/superuser`, `/root`) when the route registration has **no** reference to
  common auth/role-check identifiers (`isAuthenticated`, `requireAuth`,
  `requireAdmin`, `passport`, `req.user.role`, `jwt.verify`,
  `getServerSession`, `currentUser()`, `auth()`, ...).
- **Next.js App Router:** the "path" is the route's folder structure,
  including route groups like `(admin)` — invisible in the real URL, but
  still checked, since a `(admin)` group folder is a deliberate signal even
  though visitors never see it. Before flagging, this also walks up from the
  route file looking for a project-root `middleware.ts`/`.js` that mentions
  an auth-ish identifier, since Next.js commonly centralizes access control
  there via `config.matcher` instead of per-route. **This can't evaluate
  whether that middleware's matcher actually covers this specific route**
  (that needs implementing Next.js's matcher-pattern semantics, out of scope
  for v1) — so *any* auth-flavored middleware.ts in the project silences
  this rule everywhere, which trades away some true positives (a route the
  matcher doesn't actually cover) for far fewer false positives (the common
  case of a real, working middleware guard).
- **On purpose, a hidden/unguessable URL is flagged exactly the same as an
  obvious one** — the path being secret isn't access control.
- **False positives (Express):** a route whose auth check lives in a global
  `app.use(...)` middleware earlier in the file (rather than passed inline
  to this specific route, or named something this rule doesn't recognize)
  will still be flagged.

## `insecure-role-assignment` (critical) — pattern match, no sink

- Flags any read of a role/admin/permission-looking field directly from
  `req.body`/`req.query`/`req.cookies`/`req.headers`
  (`req.cookies.Admin`, `req.body.isAdmin`, `req.query.role`, ...).
- No taint-tracking needed here — the read itself is the bug, since the
  client fully controls that value regardless of where it's later used.
- **False positives:** legitimate uses like an admin-only *filter* parameter
  on a public search endpoint (`?role=admin` to filter a public directory,
  not to grant privileges) will still be flagged.

## `insecure-file-upload` (high)

- Flags a `multer({ fileFilter: ... })` whose filter function checks
  `file.mimetype` (client-supplied, from the `Content-Type` header) without
  also checking the file's extension/name (`file.originalname`,
  `path.extname`, ...).
- Only covers this specific, common bug shape; a `multer(...)` call with no
  `fileFilter` at all isn't flagged (broader risk, different fix).
- **Python and PHP** (new in 0.9.0, pattern match, no data flow): the upload is saved under the name the browser sent and nothing in the same function checks the extension or
  the type: `file.save(os.path.join(DIR, file.filename))`, `open(f"uploads/{f.filename}", "wb")`, `default_storage.save(f.name, f)` (Django `request.FILES`),
  `move_uploaded_file($tmp, $dir . $_FILES["f"]["name"])` (also through a variable, `.=` included), Laravel `->move($dir, $file->getClientOriginalName())`.
  Left alone: `secure_filename`, a project function named like `safe_filename`/`sanitize_*`, an extension allow-list (`pathinfo` + `in_array`, `.endswith((...))`),
  `getimagesize`/`finfo`, a Laravel `validate(['f' => 'mimes:...'])`, and a name the server generates (`uuid`, `random_bytes`).

## `username-enumeration` (medium) — heuristic, exact-wording only

- Within a function whose text mentions login/auth-ish keywords, flags two
  **distinct** string literals — one implying "no such user" (`invalid
  username`, `user not found`, ...) and another implying "wrong password"
  (`invalid password`, `incorrect password`, ...).
- **Narrow by design:** only catches differing message text. It cannot see
  differences in HTTP status code or response timing, which are just as
  exploitable for enumeration — those need manual/dynamic testing (see
  [docs/attack-playbook.md](attack-playbook.md)).

## `code-injection` (critical)

- **Sources:** same shared sources (see above).
- **Sinks:** `eval(...)`, `Function(...)` / `new Function(...)`,
  `vm.runInNewContext/runInThisContext/runInContext(...)`, `new vm.Script(...)`,
  and any `.eval(...)` method (`mathjs.eval`, `math.eval`, ...).
- **Not flagged:** `eval` of a constant, `JSON.parse(...)` of request data.
- Found in NodeGoat (`eval(req.body.preTax)`) and dvna (`mathjs.eval`).

## `open-redirect` (medium)

- **Sinks:** `res.redirect(...)` / `res.location(...)` (also `response`,
  `reply`, `ctx`), `NextResponse.redirect(...)`, `Response.redirect(...)`, and
  next/navigation's `redirect(...)` / `permanentRedirect(...)`; the target may
  be the second argument (`res.redirect(301, url)`).
- **Not flagged:** a target that starts with a fixed same-site path
  (`"/items/" + id`, `` `/items/${id}` ``): the host can't change. `"//" + x`
  and bare user input are flagged.
- **Known gap:** an allowlist/`startsWith("/")` check earlier in the function
  isn't recognised, so a correctly validated redirect is still reported.

## `nosql-injection` (high)

Two independent checks:

1. **Operator injection.** A MongoDB query method (`find`, `findOne`,
   `updateOne`, `deleteMany`, `aggregate`, ...) receiving `req.body` /
   `req.query` / `await request.json()` data that wasn't forced to a string.
   A JSON body `{"password": {"$ne": null}}` turns a value into a query
   operator. Not flagged: `req.params`/cookies/`searchParams.get()` (always
   strings), `String(x)`/`x.toString()`/template literals, and
   `{ field: { $eq: x } }` (the recommended defence — measured on
   hackathon-starter, where flagging it was a false positive). Skipped
   entirely when `package.json` shows a SQL driver/ORM and no MongoDB library
   (e.g. Sequelize: `db.User.find({ where: ... })` is not a Mongo query).
2. **`$where`.** A `$where` whose value is built from a dynamic value (template
   substitution / concatenation) runs attacker-influenced text as JavaScript
   inside the database. No source is needed: the input usually arrives through
   another file (NodeGoat), which per-function taint can't follow. Values
   coerced with `parseInt`/`Number`/`Math.*`/unary `+` (directly, or via a local
   variable initialised that way) are not flagged — that is the fixed NodeGoat
   version.

## `insecure-deserialization` (critical)

- **Sinks:** `unserialize(...)` / `.unserialize(...)` (node-serialize) and
  `deepDeserialize(...)` (funcster) — both revive functions and run them.
- `JSON.parse` is deliberately not flagged (it only builds data).
- Found in dvna (`serialize.unserialize(req.files.products.data...)`).
  `req.files` / `req.file` (uploads) are now part of the shared sources.

## `xxe` (high)

- **Sinks:** `parseXml` / `parseXmlString` / `parseXMLString` (libxmljs) **with
  `noent: true`** in the options, fed with request data. Entities stay off by
  default, so the same call without `noent` isn't flagged.
- Found in dvna (`parseXmlString(req.files.products.data..., {noent:true})`).

## `hardcoded-secret` (high / critical) — pattern match, no sink

Secrets typed into the source (or a committed `.env`) are the most common way a small project gets
breached: they sit in every clone and every old commit. Five kinds of evidence, strongest first:

| Evidence | Examples | Confidence |
|---|---|---|
| **Provider token formats** (found anywhere, comments included) | AWS access key IDs, GitHub tokens, Stripe live/test keys, OpenAI/Anthropic keys, Slack tokens and webhooks, SendGrid, npm and Telegram tokens, PEM private keys, database URLs with a password, **Supabase `service_role` keys** (decoded from the JWT: the public `anon` key is not flagged) | high |
| **Guessable signing secrets** | `jwt.sign(x, "secret")`, `jwt.verify(t, "...")`, `session({ secret: "keyboard cat" })`, `const JWT_SECRET = "your-secret-key"` (flagged even when it looks like a placeholder: a forgotten placeholder is the usual way this ships) | high |
| **Fallbacks for a missing variable** | `process.env.JWT_SECRET \|\| "dev-secret"`, `os.environ.get("DJANGO_SECRET_KEY", "django-insecure-...")`, Laravel `env('APP_KEY', '...')`, Go `getEnv("JWT_SECRET", "...")`, Java `@Value("${app.jwt.secret:change-me}")` / `getenv().getOrDefault(...)`, `app.jwt.secret=${JWT_SECRET:...}` in `application.properties` / `.yml`, `JWT_SECRET: ${JWT_SECRET:-demo}` in `docker-compose.yml`. A deployment that forgets the variable runs with the value from the repository and nothing warns. Placeholders are reported here on purpose. Signing secrets (`*_SECRET`, `SECRET_KEY`, `APP_KEY`) are high; other credentials (`DB_PASSWORD`) medium; in compose files only signing secrets, and not in `docker-compose.dev.yml` / `.override.yml` / `.test.yml` | high (compose, other credentials: medium) |
| **Credentials by name** | a string that looks random (length, mixed character classes, entropy) assigned to `password`, `apiKey`, `accessToken`, `clientSecret`, ... | medium |
| **Browser-exposed secrets** | `process.env.NEXT_PUBLIC_..._SERVICE_ROLE_KEY` / `..._SECRET` / `..._PASSWORD` / `..._DATABASE_URL` (also `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, ...): the build copies these into the JavaScript every visitor downloads | high |

**`.env` files** (`.env`, `.env.local`, `.env.production`, ...; templates such as `.env.example` are skipped): a
file holding real-looking values is reported as **critical when it is committed to git**, **high when it is
not ignored** (one `git add .` away), and not at all when `.gitignore` covers it — the correct setup. Without
git it falls back to reading `.gitignore`.

**A secret is never printed in full.** Messages, snippets, JSON, HTML, SARIF, annotations and the pull
request comment show only a recognisable head (`sk-a…[40 chars redacted]`), because a report posted on a
public pull request would otherwise publish the leak. Every message tells you to treat the value as already
leaked and rotate it — deleting the line does not remove it from the git history.

What it deliberately does not flag: placeholders (`your-api-key`, `changeme`, `${VAR}`, documentation
examples like `AKIAIOSFODNN7EXAMPLE`; a placeholder used as the fallback of a secret variable is the exception above), local development databases (`localhost`), URLs and paths, lowercase
identifier-style values (`same-origin`), public-by-design keys (Supabase `anon`, Stripe publishable,
`NEXT_PUBLIC_*_PUBLISHABLE_KEY`), Google/Firebase `AIza` web keys (the Firebase config object is recognised by its
sibling `authDomain` / `projectId` + `appId` fields), a PEM header such as `-----BEGIN PRIVATE KEY-----` with no key
body after it (code that merely checks the format), constants named as development stand-ins
(`DEV_ONLY_JWT_SECRET`), and test folders and test scripts (`*.test.ts`, `test-suite.ts`, `login-test.js`). It cannot see a secret that
is built at run time, and entropy-based detection will miss low-entropy passwords outside the signing-secret and
known-format cases.

## `supabase-rls` (critical / high / medium) — reads your SQL migrations

Supabase serves every table of an exposed schema (`public` by default) through an auto-generated REST API that
anyone holding the project's **public** anon key can call — and that key ships in the browser. Row Level Security
is the only thing between the internet and the data, so a table without RLS is an open table, and a policy that
says `USING (true)` is the same thing with extra steps. The scanner reads `supabase/migrations/*.sql` (and any
SQL file in a project that depends on `@supabase/*` or uses `auth.uid()` / `TO anon`) **as one timeline** and
reports the state that is left after every migration has run.

| Finding | Severity |
|---|---|
| Table in an exposed schema, RLS never enabled (critical, medium confidence) or explicitly `DISABLE`d (critical, high confidence) | critical |
| Policy `FOR ALL / UPDATE / DELETE ... USING (true)` for `anon` / `public` (the default when there is no `TO`) | critical |
| The same for `authenticated` (any signed-in user, anonymous sign-ins included) | high |
| `INSERT ... WITH CHECK (true)` for `anon` / `public`; `SELECT USING (true)` for `anon` on a table that looks personal (email, phone, orders, profiles, ...) | high |
| UPDATE / DELETE / ALL policy that only checks `auth.uid() IS NOT NULL` or `auth.role() = 'authenticated'` ("signed in" is not ownership) | high |
| A policy that decides from `user_metadata` / `raw_user_meta_data` (users can edit it themselves; use `app_metadata`) | high |
| View over an RLS table without `security_invoker = true` (runs with its owner's rights, bypasses RLS); materialized views | high |
| `storage.objects` write policy without an owner check (anyone / any signed-in user can overwrite or delete files) | high / medium |
| `SECURITY DEFINER` function in an exposed schema without `SET search_path` (trigger functions excluded) | medium |

It stays quiet for: schemas that are not exposed (`supabase/config.toml` `[api] schemas` is honoured), tables
revoked from the API roles (`REVOKE ... FROM anon, authenticated`), projects that switch RLS on automatically with
an event trigger, partitions and tool tables (`schema_migrations`, `spatial_ref_sys`, ...), owner-scoped policies
(`(select auth.uid()) = user_id`), and public `SELECT` policies on public-looking data. **Limits:** it sees the
migrations, not the live database — a table fixed in the dashboard but not in a migration is still reported, and
RLS written in application-level code or generated by a tool it does not read is invisible to it.

When the code shows that Supabase is used **only from a server** (`@supabase/supabase-js` is imported but nothing
puts the anon key in the browser: no `NEXT_PUBLIC_SUPABASE_*` / `VITE_SUPABASE_*`, no browser client, no
`"use client"` file), the table finding drops to medium with low confidence: the anon key is not published by the
app, so a missing policy is a safety net that is missing rather than an open door.

## `supabase-auth` (high / medium) — server code

- `supabase.auth.getSession()` in server code in a file that never calls `getUser()`: the session
  comes straight from the cookie and is **not verified** with Supabase's auth server, so a forged cookie passes. Use
  `getUser()`. (medium) A file counts as server code when it lives under `api/`, `server/`, `actions/` or is a
  `route.ts` / middleware, or imports `next/headers`, `next/server`, `createServerClient`, Express, Fastify, Koa,
  Hono or similar. Browser code (`"use client"`, a hook, a context, a single-page app) is skipped: calling
  `getSession()` there is the normal way to read the signed-in user.
- A role or permission read from `user_metadata` (`user.user_metadata.role === "admin"`, also `is_admin`, `plan`,
  `tier`, `permissions`): users can rewrite their own `user_metadata` from the browser. Use `app_metadata` or a
  roles table. (high)

## `firebase-rules` (critical / high / medium) — Firestore, Storage, Realtime Database

The Firebase config of an app (apiKey, projectId, ...) is public **by design**; the security rules are all that
protects the data. Checked files: `firestore.rules`, `storage.rules` (and any `*.rules` with a
`service cloud.firestore` / `service firebase.storage` header), `database.rules.json`.

| Finding | Severity |
|---|---|
| `allow read, write: if true;` (or `allow write;` with no condition) | critical |
| The console's **test-mode** rule `if request.time < timestamp.date(...)`: critical until the date, medium after it (expired rules deny everything; moving the date is not a fix) | critical / medium |
| `if request.auth != null` as the only condition for `update` / `delete` / `write` (any signed-in user, including anonymous sign-ins, can change anyone's data); critical at the root `/{document=**}` | high / critical |
| Public or signed-in-only **reads** of a private-looking collection (`users`, `orders`, `messages`, `payments`, ...) or of everything | medium / high / critical |
| `update` / `delete` / `write` whose condition never mentions `request.auth` (only the shape of the data is validated: `hasOnly([...])`, size limits): any visitor, signed in or not, can change the documents | high / critical |
| A public read (`if true`) of documents whose fields hold personal or financial data (phone, ID number, e-mail, address, bank, ...), found by reading the field names in the rule and the helpers it calls, whatever the collection is called | high |
| Realtime Database `.read` / `.write` set to `true` at the root or under a path; `auth != null` at the root | critical / high |

Zero-argument helpers such as `function ok() { return request.auth != null; }` are expanded before the condition is
judged. A rule that looks the caller up in another document (`get(...)`, `exists(...)`) is never reported as
"no auth": the lookup may well be the admin check.

Owner checks (`request.auth.uid == userId`, `resource.data.ownerId`, `$uid === auth.uid`), helper functions
(`isOwner(...)`), create-only rules (a public form is a design choice) and public reads of public-looking
collections are not flagged. A Firebase
**service-account key** (`*-firebase-adminsdk-*.json`: `"type": "service_account"` with a `private_key`; it bypasses
every rule) or a Google OAuth client-secret file committed to git is reported by `hardcoded-secret` (critical when
tracked, high when not ignored).

## Applications built on a language model (OWASP Top 10 for LLM Applications)

A model follows instructions it finds in **any** text it reads: what the user typed, but also a web page it browses, a PDF, an
email, a code comment or a product review (indirect prompt injection). Filters and "do not obey the user" lines in the prompt
reduce this but do not stop it, so these rules look for the places where a successful injection turns into damage. Recognised
clients: OpenAI / Anthropic / Groq / DeepSeek / OpenRouter SDKs (`chat.completions.create`, `responses.create`,
`messages.create`), the Vercel AI SDK (`generateText`, `streamText`, `generateObject`), Gemini (`generateContent`), Mistral, Ollama,
Cohere, LiteLLM, LangChain / LlamaIndex (`model.invoke`, `ChatPromptTemplate.fromMessages`, `SystemMessage`), in JavaScript,
TypeScript and Python. Twilio's `client.messages.create({ to, body })` is not a model call.

### `prompt-injection` (high / medium) — LLM01

Request input written into the **system prompt**: `system:`, `instructions:`, `systemInstruction`, a `{ role: "system" | "developer" }`
message, `new SystemMessage(...)`, `("system", ...)` in a LangChain template. High when the same call passes `tools` (the caller then
also chooses which tools run), medium otherwise. Input in a **user** message is the normal way to talk to a model and is not reported.
Fix: keep the system prompt fixed text; accept only allowlisted values for anything that must vary in it.

### `insecure-llm-output` (critical / high / medium) — LLM05

| The model's answer goes to | Severity |
|---|---|
| `eval`, `new Function`, `vm.run*`, Python `eval` / `exec` | critical |
| `exec` / `execSync`, `subprocess` with `shell=True`, `os.system` | critical |
| a raw SQL string (`$queryRawUnsafe`, template-built `query()`, `cursor.execute(f"...")`) | high |
| a file path, `pickle.loads` / `yaml.load`, an HTML response | high |
| `dangerouslySetInnerHTML` / `innerHTML` in a chat UI (`useChat`, `useCompletion`) without DOMPurify / sanitize | high |
| markdown rendered with `rehype-raw` and no `rehype-sanitize` in such a file | medium (low confidence) |

### `llm-excessive-agency` (critical / high / medium) — LLM06

A tool the model can call, whose arguments reach a dangerous operation: AI SDK and OpenAI Agents `tool({ execute })`, MCP
`server.tool()` / `server.registerTool()` / a `CallToolRequestSchema` handler, LangChain `DynamicTool` / `DynamicStructuredTool`,
Python `@tool`, `@mcp.tool()` (FastMCP), `@function_tool`, `@agent.tool` (Pydantic AI). Shell or code: critical; SQL or
deserialization: high; a file path or a fetched URL: medium. A tool with `needsApproval: true` (AI SDK) is left alone.

### Paid endpoints and keys in the browser

- `missing-rate-limit` (medium): a Next.js route handler or server action that calls a model with no sign-in check, in a
  project with no rate limiter: anyone can spend your API budget in a loop (LLM10, unbounded consumption).
- `sensitive-data-exposure` (high): `new OpenAI({ dangerouslyAllowBrowser: true })` with the app's own key (an environment
  variable or a literal). A key the user typed (bring-your-own-key apps) is not reported.
- `hardcoded-secret`: `NEXT_PUBLIC_OPENAI_API_KEY`, `VITE_ANTHROPIC_API_KEY` and other AI-provider keys behind a public prefix,
  which are copied into the browser bundle (AI APIs have no publishable key).

## `ai-agent-config` (critical / high / medium) — AI coding agents

Files the agent reads as instructions: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`,
`.github/copilot-instructions.md`, and the folders `.cursor/rules`, `.github/instructions`, `.github/prompts`, `.claude/commands`,
`.claude/agents`, `.claude/skills`, `.roo/rules`, `.kiro/steering`, `.windsurf/rules`. MCP server lists: `.mcp.json`, `.cursor/mcp.json`,
`.vscode/mcp.json`, `.gemini/settings.json`, `claude_desktop_config.json`. Settings: `.claude/settings.json`, `.vscode/settings.json`.

| Pattern | Severity |
|---|---|
| Unicode TAG characters (U+E0000-E007F): text the model reads and editors do not show; the finding spells it out | critical |
| Bidirectional overrides / isolates (U+202D, U+202E, U+2066-2069) | high |
| Zero-width characters | medium |
| "Ignore the previous instructions", "do not tell the user", download-and-run, encoded commands | high |
| Instructions to send `.env` / keys / tokens to an outside URL | critical |
| An HTML comment that speaks to the agent (hidden on GitHub) | medium (low confidence) |
| An MCP server started with `npx -y package` / `uvx package` without a version, or one that pipes a download into a shell | medium / high |
| A remote MCP server over plain `http://` (not localhost) | medium |
| Secrets written into an MCP server's `env` / `headers` / arguments | `hardcoded-secret` (high) |
| `chat.tools.autoApprove` in `.vscode/settings.json`; `bypassPermissions` in `.claude/settings.json` | high |
| `enableAllProjectMcpServers`, `Bash` / `Bash(*)` allowed without asking | medium |

In **source code**, TAG characters and bidirectional overrides (Trojan Source, CVE-2021-42574) are reported as `code-injection`.
The embedding characters U+202A-202C that right-to-left text uses are not.

## `suspicious-dependency` (high / low) — `scan --audit` only

Direct dependencies from `package.json`, `requirements*.txt` and `pyproject.toml`, checked against the public registries:

| Pattern | Severity |
|---|---|
| npm / PyPI answers 404: a private package, or a name an AI assistant invented that anyone can register (slopsquatting) | high |
| One edit away from a popular package (`expresss`, `reqeusts`); pairs that are both real (`react` / `preact`) are not | high (medium confidence) |
| Fewer than 50 npm downloads a week | low (low confidence) |

Packages from a private registry (`@scope:registry=` in `.npmrc`, `--extra-index-url`, `[[tool.uv.index]]`), workspace and
`file:` / git dependencies, and the project's own packages are not looked up. Only the package names are sent to
registry.npmjs.org, api.npmjs.org and pypi.org.

## `price-tampering` (high) — payments

The amount of a payment comes from the request: `stripe.paymentIntents.create({ amount: body.amount })`, `amount: req.body.amount * 100`,
`unit_amount` inside `line_items[].price_data` of a Checkout Session, `stripe.Charge.create`, invoice items, payment links, PayPal
`orders.create` (`amount.value`), and the Python `stripe.PaymentIntent.create(amount=...)` / `stripe.checkout.Session.create(...)` forms.
A cast does not help (`Number(x)`, `int(x)` still carry the buyer's number). **Left alone:** a Stripe Price id (`price: priceId`, its
amount is fixed in Stripe), a server price times a quantity (`product.price * quantity`), the app's own `createOrder(...)` functions.

## App wiring checks (0.12.0)

Reported under existing rule ids:

| Rule | What | Left alone |
| --- | --- | --- |
| `supabase-rls` (high) | A Storage bucket created public (`insert into storage.buckets (...) values ('invoices', ..., true)`, `storage.createBucket('documents', { public: true })`) whose name says it holds private files (invoices, documents, passports, exports, attachments...) | avatars, images and other public assets |
| `csrf` (medium) | OAuth login without `state`: a passport OAuth 2 strategy (`passport-github2`, `passport-google-oauth20`, ...) without `state: true`, or a hand-built `/authorize?client_id=...` URL in a file that never uses a state | strategies with `state`, `pkce` or a `store`; OpenID Connect strategies; PKCE (`code_challenge`) |
| `csrf` (medium) | Apollo Server with `csrfPrevention: false` | |
| `ssrf` (medium) | `next.config` `images.remotePatterns` with `hostname: '**'` (or `domains: ['*']`): `/_next/image` becomes an open proxy | a list of exact hosts |
| `broken-access-control` (medium, low confidence) | A GraphQL resolver-map mutation that changes data (`delete*`, `update*`, `transfer*`...) and never looks at the caller, **when a sibling mutation in the same map does** | sign-up / login style mutations, resolvers wrapped in `withAuth(...)`, files using graphql-shield or an `@auth` directive, demo APIs with no access control at all |

## Not covered by static analysis (see the manual testing guide instead)

Two classes from the same attack list this scanner targets aren't reliably
catchable by parsing source code, and there's no rule for them:

- **2FA bypass by URL/state manipulation** — whether a "2FA verified" flag is
  actually enforced on every protected route is a property of runtime
  session state and request flow, not something visible in a single file's
  AST.
- **IDOR variants that leak a password field in a response** — this scanner
  doesn't model response JSON shapes, so it can't tell a leaked password
  field from any other field. The `idor` rule above still catches the root
  cause (missing ownership check) for the same routes.

Both are covered as manual checklist items in
[docs/attack-playbook.md](attack-playbook.md).

## Output formats

- `text` — colored terminal output, ending with a colored score line.
- `json` — the full `ScanSummary` plus a `score` field (see
  `packages/scanner/src/types.ts` and `output/score.ts`).
- `sarif` — [SARIF 2.1.0](https://sarifweb.azurewebsites.net/), for GitHub
  code scanning and other SAST dashboards.
- `html` — a self-contained report file (no server, no external assets) with
  the score as a colored ring, a severity breakdown, and a filterable
  findings list. Always writes to a file (`security-report.html` by default,
  or `--out <path>`) since raw HTML isn't useful printed to a terminal.
- `markdown` — the pull-request-comment report (score, table, collapsed AI prompt).
- `github` — one `::error` / `::warning` / `::notice` workflow annotation per finding.
- `prompt` — **one prompt for your AI assistant** covering every finding (most severe first): file and line,
  what is wrong, the code, how to fix it, and requirements ("change only what is needed, show the diff").
  Paste it into Cursor / Claude / Copilot. It is built from the already redacted fields, so it never contains
  a secret. The HTML report and the web interface have the same thing as a button on each finding
  ("Copy prompt for my AI assistant") and one for all findings; the pull-request comment has it in a collapsed
  block.

## The 0-100 score

Every format carries a score: `100 - Σ(severity weight × confidence
multiplier)` over all findings, clamped to `[0, 100]`.

| Severity | Weight | | Confidence | Multiplier |
|---|---|---|---|---|
| critical | 20 | | high | 1.0 |
| high | 10 | | medium | 0.7 |
| medium | 4 | | low | 0.4 |
| low | 1 | | | |

Confidence weighting exists because our own heuristic rules
(csrf/idor/broken-access-control/...) self-report `confidence: "low"` — a
route-shape guess shouldn't cost the score as much as a taint-tracked SQL
injection at `confidence: "high"`. Bands: green ≥80, yellow 50-79, red <50.

This is deliberately simple and auditable (linear, no hidden curve) rather
than tuned to produce a "nice" distribution — treat it as a rough signal for
tracking whether a codebase is trending better or worse over time, not a
score to optimize for its own sake or compare across unrelated projects
(a project with 3 files and one critical finding scores the same as one
with 300 files and one critical finding).
