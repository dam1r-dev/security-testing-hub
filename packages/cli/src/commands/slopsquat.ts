import { execFileSync } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { Finding, ScanResult, Severity } from "security-hub-scanner";
import { dependencyDirs } from "./osv";

/*
 * Packages that should not be installed at all.
 *  - Slopsquatting: AI assistants suggest packages that do not exist (about one in five code samples in published studies
 *    names at least one). Attackers watch for the names models invent and register them with an install script, so
 *    `npm install` of a hallucinated name runs their code. A dependency the registry does not know is either private
 *    or invented, and an invented one is free for anyone to take.
 *  - Typosquatting: a name one letter away from a popular package (expresss, reqeusts, lodahs).
 *  - A direct dependency almost nobody downloads: often fine (a niche library), sometimes a squat; worth a look.
 */

export interface DirectDependency {
  ecosystem: "npm" | "PyPI";
  name: string;
  file: string;
  line: number;
}

export interface RegistryInfo {
  ecosystem: "npm" | "PyPI";
  name: string;
  /** false: the registry answered 404. null: it could not be asked. */
  exists: boolean | null;
  weeklyDownloads?: number;
}

export type RegistryLookup = (deps: Array<{ ecosystem: "npm" | "PyPI"; name: string }>) => RegistryInfo[];

// Popular names, for the one-letter-off check. Pairs that are both real (react / preact, color / colors) are both listed.
const POPULAR_NPM = [
  "react", "react-dom", "preact", "next", "vue", "nuxt", "svelte", "angular", "express", "koa", "fastify", "hono", "axios", "lodash", "underscore", "moment",
  "dayjs", "date-fns", "chalk", "commander", "yargs", "debug", "dotenv", "uuid", "nanoid", "zod", "yup", "joi", "ajv", "classnames", "clsx", "typescript",
  "eslint", "prettier", "jest", "vitest", "mocha", "chai", "webpack", "vite", "rollup", "esbuild", "babel", "tailwindcss", "postcss", "autoprefixer", "sass",
  "mongoose", "mongodb", "prisma", "sequelize", "typeorm", "knex", "drizzle-orm", "pg", "mysql", "mysql2", "sqlite3", "redis", "ioredis", "jsonwebtoken",
  "bcrypt", "bcryptjs", "argon2", "passport", "cors", "helmet", "morgan", "multer", "body-parser", "cookie-parser", "express-session", "socket.io", "ws",
  "graphql", "apollo-server", "openai", "ai", "langchain", "stripe", "nodemailer", "sharp", "puppeteer", "playwright", "cheerio", "marked", "react-router",
  "react-router-dom", "redux", "zustand", "jotai", "swr", "react-query", "framer-motion", "three", "d3", "chart.js", "rxjs", "immer", "colors", "color",
  "glob", "rimraf", "mkdirp", "fs-extra", "semver", "minimist", "qs", "request", "node-fetch", "cross-env", "concurrently", "nodemon", "ts-node", "tsx",
  "electron", "firebase", "supabase", "jquery", "bootstrap", "react-hook-form", "formik", "styled-components", "emotion", "dompurify", "sanitize-html",
  "validator", "xlsx", "pdfkit", "winston", "pino", "bull", "bullmq", "node-cron", "luxon", "big.js", "decimal.js", "crypto-js", "lucide-react", "recharts", "echarts",
  "mathjs", "handlebars", "ejs", "pug", "nunjucks", "openapi", "swagger-ui-express", "class-validator", "class-transformer", "inversify", "tslib", "core-js",
];
const POPULAR_PYPI = [
  "requests", "urllib3", "httpx", "aiohttp", "flask", "django", "fastapi", "starlette", "uvicorn", "gunicorn", "pydantic", "sqlalchemy", "alembic", "psycopg2",
  "psycopg2-binary", "psycopg", "pymysql", "pymongo", "redis", "celery", "numpy", "pandas", "scipy", "matplotlib", "seaborn", "scikit-learn", "tensorflow",
  "torch", "torchvision", "transformers", "openai", "anthropic", "langchain", "langchain-core", "langchain-openai", "llama-index", "tiktoken", "boto3",
  "botocore", "pillow", "opencv-python", "beautifulsoup4", "lxml", "selenium", "playwright", "scrapy", "pytest", "black", "flake8", "mypy", "ruff", "isort",
  "click", "typer", "rich", "tqdm", "pyyaml", "toml", "python-dotenv", "jinja2", "markupsafe", "werkzeug", "itsdangerous", "cryptography", "pyjwt",
  "python-jose", "passlib", "bcrypt", "argon2-cffi", "python-multipart", "email-validator", "gradio", "streamlit", "jupyter", "ipython", "pytz",
  "python-dateutil", "arrow", "pendulum", "six", "setuptools", "wheel", "pip", "virtualenv", "poetry", "marshmallow", "flask-cors", "flask-login",
  "flask-sqlalchemy", "djangorestframework", "django-cors-headers", "channels", "websockets", "paramiko", "fabric", "docker", "kubernetes", "openpyxl",
  "xlrd", "reportlab", "pypdf", "pymupdf", "sentry-sdk", "loguru", "orjson", "ujson", "simplejson", "attrs", "dataclasses-json", "colorama", "termcolor",
];

/** Damerau-Levenshtein distance, stopping early above 2. */
export function editDistance(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array<number>(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) (d[0] as number[])[j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const row = d[i] as number[];
      row[j] = Math.min((d[i - 1] as number[])[j] as number + 1, (row[j - 1] as number) + 1, ((d[i - 1] as number[])[j - 1] as number) + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) row[j] = Math.min(row[j] as number, ((d[i - 2] as number[])[j - 2] as number) + 1);
    }
  }
  return (d[a.length] as number[])[b.length] as number;
}

const normalizePypi = (name: string): string => name.toLowerCase().replace(/[-_.]+/g, "-");

/** The popular package this name imitates, if it is one edit away from one (and not itself popular). */
export function lookalikeOf(name: string, ecosystem: "npm" | "PyPI"): string | undefined {
  const list = ecosystem === "npm" ? POPULAR_NPM : POPULAR_PYPI;
  const own = ecosystem === "PyPI" ? normalizePypi(name) : name.toLowerCase();
  if (own.length < 5 || own.startsWith("@") || list.some((p) => (ecosystem === "PyPI" ? normalizePypi(p) : p) === own)) return undefined;
  return list.find((p) => p.length >= 5 && editDistance(own, ecosystem === "PyPI" ? normalizePypi(p) : p) === 1 && !own.startsWith(`${p}-`) && !p.startsWith(`${own}-`));
}

function lineOf(text: string, needle: string): number {
  const index = text.indexOf(needle);
  return index < 0 ? 1 : text.slice(0, index).split("\n").length;
}

/** Private registries: names from them are not on the public one, and a 404 there means nothing. */
function privateScopes(dir: string): { all: boolean; scopes: Set<string> } {
  const scopes = new Set<string>();
  let all = false;
  try {
    for (const raw of fs.readFileSync(path.join(dir, ".npmrc"), "utf8").split("\n")) {
      const line = raw.trim();
      const scoped = /^(@[\w.-]+):registry\s*=/.exec(line);
      if (scoped) scopes.add(scoped[1] as string);
      else if (/^registry\s*=/.test(line) && !/registry\.npmjs\.org/.test(line)) all = true;
    }
  } catch {
    // no .npmrc
  }
  return { all, scopes };
}

/** Direct dependencies named in package.json and requirements*.txt / pyproject.toml, under `root`. */
export function directDependencies(root: string): DirectDependency[] {
  const deps: DirectDependency[] = [];
  const dirs = dependencyDirs(root);
  const ownPackages = new Set<string>();
  for (const dir of dirs) {
    try {
      const name = (JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8")) as { name?: string }).name;
      if (name) ownPackages.add(name);
    } catch {
      // not an npm folder
    }
  }
  for (const dir of dirs) {
    const pkgFile = path.join(dir, "package.json");
    if (fs.existsSync(pkgFile)) {
      const text = fs.readFileSync(pkgFile, "utf8");
      let pkg: Record<string, Record<string, string> | undefined> = {};
      try {
        pkg = JSON.parse(text) as typeof pkg;
      } catch {
        // unreadable package.json: npm audit reports it
      }
      const registry = privateScopes(dir);
      if (!registry.all) {
        for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
          for (const [name, spec] of Object.entries(pkg[field] ?? {})) {
            if (ownPackages.has(name) || typeof spec !== "string" || /^(?:workspace:|file:|link:|portal:|git|https?:|github:|npm:)|\//.test(spec)) continue;
            if (name.startsWith("@") && registry.scopes.has(name.split("/")[0] as string)) continue;
            deps.push({ ecosystem: "npm", name, file: pkgFile, line: lineOf(text, `"${name}"`) });
          }
        }
      }
    }
    for (const file of fs.readdirSync(dir).filter((n) => /^requirements[\w.-]*\.txt$/i.test(n)).map((n) => path.join(dir, n))) {
      const text = fs.readFileSync(file, "utf8");
      if (/^\s*--(?:index-url|extra-index-url|find-links)|^\s*-i\s/m.test(text)) continue; // a private index
      text.split("\n").forEach((raw, i) => {
        const line = raw.replace(/#.*$/, "").trim();
        const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:[<>=!~;@]|$)/.exec(line);
        if (m && !/^-|:\/\//.test(line)) deps.push({ ecosystem: "PyPI", name: m[1] as string, file, line: i + 1 });
      });
    }
    const pyproject = path.join(dir, "pyproject.toml");
    if (fs.existsSync(pyproject)) {
      const text = fs.readFileSync(pyproject, "utf8");
      if (/\[\[tool\.(?:poetry|uv)\.source\]\]|\[tool\.uv\.index\]|\[\[tool\.uv\.index\]\]/.test(text)) continue;
      const block = /^dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(text);
      for (const m of (block?.[1] ?? "").matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)/g)) deps.push({ ecosystem: "PyPI", name: m[1] as string, file: pyproject, line: lineOf(text, m[0]) });
      const poetry = /^\[tool\.poetry\.dependencies\]([\s\S]*?)(?:^\[|$(?![\s\S]))/m.exec(text);
      for (const m of (poetry?.[1] ?? "").matchAll(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=/gm)) {
        if (m[1] !== "python") deps.push({ ecosystem: "PyPI", name: m[1] as string, file: pyproject, line: lineOf(text, m[0]) });
      }
    }
  }
  const seen = new Set<string>();
  return deps.filter((d) => {
    const key = `${d.ecosystem}:${d.file}:${d.name.toLowerCase()}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

const LOOKUP_SCRIPT = `
const chunks = [];
process.stdin.on("data", (c) => chunks.push(c)).on("end", async () => {
  const deps = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  const out = [];
  const ask = async (url, accept) => {
    const res = await fetch(url, { headers: { accept: accept || "application/json" }, signal: AbortSignal.timeout(15000) });
    return res;
  };
  let next = 0;
  const worker = async () => {
    while (next < deps.length) {
      const d = deps[next++];
      const info = { ecosystem: d.ecosystem, name: d.name, exists: null };
      try {
        if (d.ecosystem === "npm") {
          const res = await ask("https://registry.npmjs.org/" + d.name.replace("/", "%2f"), "application/vnd.npm.install-v1+json");
          if (res.body) await res.body.cancel();
          info.exists = res.status === 404 ? false : res.ok ? true : null;
          if (info.exists) {
            const dl = await ask("https://api.npmjs.org/downloads/point/last-week/" + d.name);
            if (dl.ok) info.weeklyDownloads = (await dl.json()).downloads;
          }
        } else {
          const res = await ask("https://pypi.org/pypi/" + encodeURIComponent(d.name) + "/json");
          if (res.body) await res.body.cancel();
          info.exists = res.status === 404 ? false : res.ok ? true : null;
        }
      } catch (e) {}
      out.push(info);
    }
  };
  await Promise.all(Array.from({ length: 8 }, worker));
  process.stdout.write(JSON.stringify(out));
});
`;

const MAX_LOOKUPS = 300;

const defaultLookup: RegistryLookup = (deps) =>
  JSON.parse(execFileSync(process.execPath, ["-e", LOOKUP_SCRIPT], { input: JSON.stringify(deps), timeout: 180_000, maxBuffer: 16 * 1024 * 1024 }).toString()) as RegistryInfo[];

function make(severity: Severity, confidence: Finding["confidence"], message: string, dep: DirectDependency): Finding {
  return {
    ruleId: "suspicious-dependency",
    severity,
    confidence,
    message,
    location: { file: dep.file, startLine: dep.line, startColumn: 1, endLine: dep.line, endColumn: 1 },
    sourceSnippet: dep.name,
    sinkSnippet: dep.name,
  };
}

/** `--audit`: dependencies that do not exist, imitate a popular name, or are barely used. */
export function suspiciousDependencyResults(root: string, lookup: RegistryLookup = defaultLookup): { results: ScanResult[]; warnings: string[] } {
  const deps = directDependencies(root);
  if (deps.length === 0) return { results: [], warnings: [] };
  const warnings: string[] = [];
  const findings = new Map<string, Finding[]>();
  const add = (dep: DirectDependency, finding: Finding): void => {
    findings.set(dep.file, [...(findings.get(dep.file) ?? []), finding]);
  };

  const unique = [...new Map(deps.map((d) => [`${d.ecosystem}:${d.name.toLowerCase()}`, { ecosystem: d.ecosystem, name: d.name }])).values()];
  let infos: RegistryInfo[] = [];
  try {
    infos = lookup(unique.slice(0, MAX_LOOKUPS));
  } catch (err) {
    warnings.push(`--audit: could not ask the npm / PyPI registries whether the dependencies exist (${err instanceof Error ? err.message.split("\n")[0] : String(err)}).`);
  }
  if (unique.length > MAX_LOOKUPS) warnings.push(`--audit: ${unique.length} direct dependencies; the first ${MAX_LOOKUPS} were checked against the registries.`);
  const byName = new Map(infos.map((i) => [`${i.ecosystem}:${i.name.toLowerCase()}`, i]));
  // a squat has no download history: echarts / recharts are one letter apart and both real
  const established = (dep: DirectDependency): boolean => (byName.get(`${dep.ecosystem}:${dep.name.toLowerCase()}`)?.weeklyDownloads ?? 0) >= 5000;
  for (const dep of deps) {
    const popular = lookalikeOf(dep.name, dep.ecosystem);
    if (popular && !established(dep)) {
      add(
        dep,
        make(
          "high",
          "medium",
          `"${dep.name}" is one letter away from the popular package "${popular}". Typo-squatted packages copy a famous name so a slip of the keyboard (or an AI assistant's guess) installs theirs, ` +
            `whose install script then runs on your machine and your CI. Check you meant ${dep.name}; if you meant ${popular}, replace it and look for unexpected changes the install may have made.`,
          dep,
        ),
      );
    }
  }


  for (const dep of deps) {
    const info = byName.get(`${dep.ecosystem}:${dep.name.toLowerCase()}`);
    if (!info) continue;
    const registry = dep.ecosystem === "npm" ? "npm" : "PyPI";
    if (info.exists === false) {
      add(
        dep,
        make(
          "high",
          "high",
          `"${dep.name}" does not exist on ${registry}. If it is not a private package, the name was probably invented (AI assistants do this often), and anyone can register it: ` +
            "attackers watch for such names and publish packages with install scripts under them (slopsquatting). Remove it, or find the real package that does what you need.",
          dep,
        ),
      );
    } else if (info.exists && typeof info.weeklyDownloads === "number" && info.weeklyDownloads < 50) {
      add(
        dep,
        make(
          "low",
          "low",
          `"${dep.name}" is downloaded ${info.weeklyDownloads} time(s) a week on npm. That is normal for a niche library, but it is also what a freshly registered squat looks like. ` +
            "Check its repository, author and install scripts (npm view " + dep.name + ") before trusting it.",
          dep,
        ),
      );
    }
  }
  return { results: [...findings].map(([file, list]) => ({ file, findings: list })), warnings };
}
