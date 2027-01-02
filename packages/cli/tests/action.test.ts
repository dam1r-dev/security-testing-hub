import { execFileSync } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

// The action's entry point is plain JS outside the TypeScript packages.
// eslint-disable-next-line @typescript-eslint/no-require-imports
const action = require("../../../action/run.js");
// eslint-disable-next-line @typescript-eslint/no-require-imports
const scanner = require("security-hub-scanner");

interface Call {
  method: string;
  url: string;
  body?: { body: string; commit_id?: string; comments?: Array<Record<string, unknown>> };
}

const VULNERABLE = (name: string) => `app.get("/${name}", (req, res) => { db.query("SELECT " + req.query.${name}); });\n`;

describe("GitHub Action orchestrator (action/run.js)", () => {
  let dir: string;
  let outputFile: string;
  let summaryFile: string;
  let logs: string[];
  let calls: Call[];

  const git = (...args: string[]) =>
    execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], {
      cwd: dir,
      stdio: "pipe",
      encoding: "utf8",
    });
  const write = (rel: string, source: string) => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), source);
  };

  /** A fake GitHub API. `existing` = comments already on the pull request. */
  const fakeFetch =
    (existing: Array<{ id: number; body: string; user: { type: string } }> = [], status = 200) =>
    async (url: string, init: { method: string; body?: string }) => {
      calls.push({ method: init.method, url, body: init.body ? JSON.parse(init.body) : undefined });
      return {
        ok: status < 400,
        status,
        json: async () => (init.method === "GET" ? existing : { id: 99 }),
      };
    };

  const baseEnv = (extra: Record<string, string> = {}) => ({
    GITHUB_WORKSPACE: dir,
    GITHUB_OUTPUT: outputFile,
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_REPOSITORY: "o/r",
    GITHUB_SHA: "deadbeef",
    GITHUB_EVENT_NAME: "pull_request",
    GITHUB_BASE_REF: "main",
    GITHUB_EVENT_PATH: path.join(dir, ".event.json"),
    RUNNER_TEMP: dir,
    INPUT_PATH: ".",
    INPUT_GITHUB_TOKEN: "t0ken",
    ...extra,
  });

  const exec = (env: Record<string, string>, fetchImpl = fakeFetch()) =>
    action.run(env, { scanner, fetch: fetchImpl, log: (line: string) => logs.push(line) });

  const outputs = (): Record<string, string> =>
    Object.fromEntries(
      fs
        .readFileSync(outputFile, "utf8")
        .split("\n")
        .filter(Boolean)
        .map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]),
    );

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "sh-action-"));
    outputFile = path.join(dir, ".gh-output");
    summaryFile = path.join(dir, ".gh-summary");
    logs = [];
    calls = [];
    git("init", "-q");
    git("checkout", "-q", "-b", "main");
    write("src/old.js", VULNERABLE("old"));
    write(".gitignore", ".gh-*\n.event.json\n*.sarif\n");
    git("add", "-A");
    git("commit", "-q", "-m", "base");
    git("update-ref", "refs/remotes/origin/main", "main"); // what `git fetch origin main` would leave behind
    git("checkout", "-q", "-b", "feature");
    write("src/new.js", VULNERABLE("added"));
    git("add", "-A");
    git("commit", "-q", "-m", "change");
    fs.writeFileSync(
      path.join(dir, ".event.json"),
      JSON.stringify({ pull_request: { number: 7, head: { sha: "abc123" } } }),
    );
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  it("on a pull request: scans everything, reports only the changed files, annotates and comments", async () => {
    await exec(baseEnv());

    expect(outputs()).toMatchObject({ findings: "1", failed: "false" });
    const annotations = logs.filter((l) => l.startsWith("::error") || l.startsWith("::warning"));
    expect(annotations).toHaveLength(1);
    expect(annotations[0]).toContain("file=src/new.js,line=1");

    expect(calls.map((c) => c.method)).toEqual(["GET", "POST"]);
    expect(calls[1]?.url).toBe("https://api.github.com/repos/o/r/issues/7/comments");
    const comment = calls[1]?.body?.body ?? "";
    expect(comment).toContain("<!-- security-testing-hub-report -->");
    expect(comment).toContain("src/new.js:1");
    expect(comment).not.toContain("src/old.js");
    expect(comment).toContain("https://github.com/o/r/blob/abc123/src/new.js#L1");
    expect(comment).toContain("1 more finding(s) in files this change does not touch");
    expect(fs.readFileSync(summaryFile, "utf8")).toContain("Security Testing Hub");
  });

  it("with changed-only off, reports the whole project", async () => {
    await exec(baseEnv({ INPUT_CHANGED_ONLY: "false" }));
    expect(outputs().findings).toBe("2");
  });

  it("updates its own earlier comment instead of posting a new one", async () => {
    const marker = "<!-- security-testing-hub-report -->";
    await exec(baseEnv(), fakeFetch([{ id: 41, body: `${marker}\nold`, user: { type: "Bot" } }]));
    expect(calls.map((c) => `${c.method} ${c.url.split("/issues/")[1]}`)).toEqual(["GET 7/comments?per_page=100&page=1", "PATCH comments/41"]);
  });

  it("never rewrites a comment a person wrote, even if it contains the marker", async () => {
    const marker = "<!-- security-testing-hub-report -->";
    await exec(baseEnv(), fakeFetch([{ id: 5, body: `${marker} look`, user: { type: "User" } }]));
    expect(calls.map((c) => c.method)).toEqual(["GET", "POST"]);
  });

  it("only warns when the token can't comment (pull requests from forks)", async () => {
    await exec(baseEnv(), fakeFetch([], 403));
    expect(logs.some((l) => l.startsWith("::warning::Could not post the pull request comment"))).toBe(true);
    expect(outputs().findings).toBe("1"); // the check itself still completed
  });

  it("does not comment when comment is off or there is no token", async () => {
    await exec(baseEnv({ INPUT_COMMENT: "false" }));
    await exec(baseEnv({ INPUT_GITHUB_TOKEN: "" }));
    expect(calls).toHaveLength(0);
  });

  it("flags the run as failed only when a reported finding reaches fail-on", async () => {
    await exec(baseEnv({ INPUT_FAIL_ON: "critical" }));
    expect(outputs().failed).toBe("true");
    expect(logs.some((l) => l.startsWith("::error::1 finding(s) at or above \"critical\""))).toBe(true);

    fs.writeFileSync(outputFile, "");
    await exec(baseEnv({ INPUT_FAIL_ON: "critical", INPUT_SEVERITY: "critical", INPUT_PATH: "src/../src" }));
    expect(outputs().failed).toBe("true");

    fs.writeFileSync(outputFile, "");
    git("checkout", "-q", "main"); // nothing changed relative to main: the old bug is not this PR's business
    await exec(baseEnv({ INPUT_FAIL_ON: "critical" }));
    expect(outputs()).toMatchObject({ findings: "0", failed: "false" });
  });

  it("on a push (no pull request): full report, no base-branch lookup, no comment", async () => {
    await exec(baseEnv({ GITHUB_EVENT_NAME: "push", GITHUB_BASE_REF: "" }));
    expect(outputs().findings).toBe("2");
    expect(calls).toHaveLength(0);
  });

  it("writes SARIF with repository-relative paths when asked", async () => {
    await exec(baseEnv({ INPUT_SARIF: "true", INPUT_CHANGED_ONLY: "false" }));
    const file = outputs()["sarif-file"] ?? "";
    expect(file).toMatch(/security-testing-hub\.sarif$/);
    const sarif = JSON.parse(fs.readFileSync(file, "utf8"));
    const uris = sarif.runs[0].results.map((r: { locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }> }) => r.locations[0]?.physicalLocation.artifactLocation.uri).sort();
    expect(uris).toEqual(["src/new.js", "src/old.js"]);
  });

  it("honours ignore patterns and counts what comments hide", async () => {
    write("src/third.js", `app.get("/t", (req, res) => {\n  // security-hub-ignore\n  db.query("SELECT " + req.query.t);\n});\n`);
    git("add", "-A");
    git("commit", "-q", "-m", "third");
    await exec(baseEnv({ INPUT_IGNORE: "# comment\nsrc/new.js\n" }));
    expect(outputs().findings).toBe("0");
    expect(calls[1]?.body?.body).toContain("1 finding(s) hidden by `security-hub-ignore` comments");
  });

  it("uses the project's .security-hub.json: its failOn gates the check, its disabled rules are not reported", async () => {
    write(".security-hub.json", '{"failOn": "critical"}');
    await exec(baseEnv());
    expect(outputs()).toMatchObject({ findings: "1", failed: "true" });

    fs.writeFileSync(outputFile, "");
    write(".security-hub.json", '{"failOn": "critical", "disable": ["sql-injection"]}');
    await exec(baseEnv());
    expect(outputs()).toMatchObject({ findings: "0", failed: "false" });
    expect(fs.readFileSync(summaryFile, "utf8")).toContain("their rules are disabled in `.security-hub.json`");

    write(".security-hub.json", '{"disabel": []}');
    await expect(exec(baseEnv())).rejects.toThrow(/unknown setting "disabel"/);
  });

  it("hides what the baseline already knows, unless the baseline input is off", async () => {
    const push = { GITHUB_EVENT_NAME: "push", INPUT_FAIL_ON: "critical" };
    write(".security-hub-baseline.json", scanner.serializeBaseline(scanner.createBaseline(scanner.scanPath(dir), dir)));
    await exec(baseEnv(push));
    expect(outputs()).toMatchObject({ findings: "0", failed: "false" });
    expect(fs.readFileSync(summaryFile, "utf8")).toContain("existing finding(s) are in the baseline");

    fs.writeFileSync(outputFile, "");
    await exec(baseEnv({ ...push, INPUT_BASELINE: "false" }));
    expect(outputs()).toMatchObject({ findings: "2", failed: "true" });

    fs.writeFileSync(outputFile, "");
    write("src/newer.js", VULNERABLE("brandnew")); // not in the baseline: reported again
    git("add", "-A");
    git("commit", "-q", "-m", "another");
    await exec(baseEnv(push));
    expect(outputs()).toMatchObject({ findings: "1", failed: "true" });
  });

  describe("one-click fix suggestions", () => {
    const PG = [
      'const { Pool } = require("pg");',
      "const db = new Pool();",
      'app.get("/u/:id", async (req, res) => {',
      "  const rows = await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);",
      "  res.json(rows);",
      "});",
      "",
    ].join("\n");

    beforeEach(() => {
      write("package.json", '{ "dependencies": { "pg": "8.0.0" } }\n');
      write("src/users.js", PG);
      git("add", "-A");
      git("commit", "-q", "-m", "users route");
    });

    it("posts a review with a suggestion on the line the pull request adds", async () => {
      await exec(baseEnv());
      const review = calls.find((c) => c.url.endsWith("/pulls/7/reviews"));
      expect(review?.method).toBe("POST");
      expect(review?.body?.commit_id).toBe("abc123");
      expect(review?.body?.comments).toEqual(expect.arrayContaining([
        expect.objectContaining({ path: "src/users.js", line: 4, side: "RIGHT", body: expect.stringContaining("```suggestion\n  const rows = await db.query(`SELECT * FROM users WHERE id = $1`, [req.params.id]);\n```") }),
      ]));
      expect(logs).toContain("Posted 2 fix suggestion(s) on the pull request.");
    });

    it("does not post the same suggestion twice, and can be turned off", async () => {
      await exec(baseEnv());
      const posted = calls.find((c) => c.url.endsWith("/pulls/7/reviews"))?.body?.comments ?? [];
      calls = [];
      const again = async (url: string, init: { method: string; body?: string }) => {
        calls.push({ method: init.method, url, body: init.body ? JSON.parse(init.body) : undefined });
        const existing = url.includes("/pulls/7/comments") ? posted.map((p, i) => ({ ...p, id: i, body: String(p.body ?? ""), user: { type: "Bot" } })) : [];
        return { ok: true, status: 200, json: async () => (init.method === "GET" ? existing : { id: 1 }) };
      };
      await exec(baseEnv(), again);
      expect(calls.some((c) => c.url.endsWith("/reviews"))).toBe(false);
      calls = [];
      await exec(baseEnv({ INPUT_SUGGESTIONS: "false" }));
      expect(calls.some((c) => c.url.includes("/pulls/"))).toBe(false);
    });

    it("suggests nothing for lines the pull request did not add", async () => {
      git("checkout", "-q", "main");
      write("package.json", '{ "dependencies": { "pg": "8.0.0" } }\n');
      write("src/users.js", PG);
      git("add", "-A");
      git("commit", "-q", "-m", "on main already");
      git("update-ref", "refs/remotes/origin/main", "main");
      git("checkout", "-q", "feature");
      git("merge", "-q", "--no-edit", "-X", "theirs", "main");
      await exec(baseEnv({ INPUT_CHANGED_ONLY: "false" }));
      const comments = calls.find((c) => c.url.endsWith("/reviews"))?.body?.comments ?? [];
      expect(comments.map((c) => c.path)).toEqual(["src/new.js"]); // users.js came from main: not this pull request's lines
    });
  });

  describe("suppressions a pull request adds", () => {
    it("uses the base branch's baseline, so entries the pull request adds hide nothing", async () => {
      // the pull request records its own new finding in the baseline
      write(".security-hub-baseline.json", scanner.serializeBaseline(scanner.createBaseline(scanner.scanPath(dir), dir)));
      git("add", "-A");
      git("commit", "-q", "-m", "baseline everything");
      await exec(baseEnv({ INPUT_FAIL_ON: "critical" }));
      expect(outputs()).toMatchObject({ findings: "1", failed: "true" });
      const comment = calls[1]?.body?.body ?? "";
      expect(comment).toContain("Suppressions changed in this pull request");
      expect(comment).toContain("`.security-hub-baseline.json` is changed (the base branch's version of the baseline was used");
    });

    it("still honours the baseline the base branch already has", async () => {
      git("checkout", "-q", "main");
      write(".security-hub-baseline.json", scanner.serializeBaseline(scanner.createBaseline(scanner.scanPath(dir), dir)));
      git("add", "-A");
      git("commit", "-q", "-m", "adopt");
      git("update-ref", "refs/remotes/origin/main", "main");
      git("checkout", "-q", "feature");
      git("merge", "-q", "--no-edit", "main");
      await exec(baseEnv({ INPUT_CHANGED_ONLY: "false" }));
      expect(outputs()).toMatchObject({ findings: "1" }); // old.js is known on main, new.js is not
      expect(calls[1]?.body?.body ?? "").not.toContain("Suppressions changed");
    });

    it("annotates every security-hub-ignore comment the pull request adds and lists it in the comment", async () => {
      write("src/new.js", `// security-hub-ignore sql-injection -- trust me\n${VULNERABLE("added")}`);
      git("add", "-A");
      git("commit", "-q", "-m", "hide it");
      await exec(baseEnv());
      expect(outputs()).toMatchObject({ findings: "0" });
      const warning = logs.find((l) => l.includes("title=Suppression added"));
      expect(warning).toContain("::warning file=src/new.js,line=1,");
      expect(warning).toContain("security-hub-ignore sql-injection -- trust me");
      expect(calls[1]?.body?.body ?? "").toContain("`src/new.js:1` adds `// security-hub-ignore sql-injection -- trust me`");
    });

    it("lists only directives that hide a finding, not the text of a test or a string", async () => {
      write("tests/fixture.test.js", 'const sample = "// security-hub-ignore xss";\n');
      write("src/other.js", 'const note = "see // security-hub-ignore in the docs";\n');
      git("add", "-A");
      git("commit", "-q", "-m", "mentions");
      await exec(baseEnv());
      expect(logs.some((l) => l.includes("Suppression added"))).toBe(false);
      expect(calls[1]?.body?.body ?? "").not.toContain("Suppressions changed");
    });

    it("escapes what the pull request controls in the workflow command", () => {
      const fake = {
        exec: () => "diff --git a/x b/x\n--- a/x\n+++ b/we,ird:name.js\n@@ -0,0 +5 @@\n+x(); // security-hub-ignore %0A::error::boom\n",
      };
      const changes = action.suppressionChanges("origin/main", fake);
      expect(changes.comments).toEqual([{ file: "we,ird:name.js", line: 5, text: "// security-hub-ignore %0A::error::boom" }]);
    });

    it("says nothing on a pull request that touches no suppression", async () => {
      await exec(baseEnv());
      expect(logs.some((l) => l.includes("Suppression added"))).toBe(false);
      expect(calls[1]?.body?.body ?? "").not.toContain("Suppressions changed");
    });
  });

  it("shows Armo in the comment and the job summary, unless the mascot input is off", async () => {
    await exec(baseEnv());
    expect(fs.readFileSync(summaryFile, "utf8")).toContain('<img src="https://dam1r-dev.github.io/security-testing-hub/assets/mascot-');
    expect(calls.find((c) => c.method === "POST")?.body?.body).toContain("<img");

    fs.writeFileSync(summaryFile, "");
    calls = [];
    await exec(baseEnv({ INPUT_MASCOT: "false" }));
    expect(fs.readFileSync(summaryFile, "utf8")).not.toContain("<img");
    expect(calls.find((c) => c.method === "POST")?.body?.body).not.toContain("<img");
  });

  it("rejects bad inputs with a clear message instead of running", async () => {
    await expect(exec(baseEnv({ INPUT_VERSION: "1.0.0; rm -rf /" }))).rejects.toThrow(/Input "version"/);
    await expect(exec(baseEnv({ INPUT_VERSION: "--registry=http://evil" }))).rejects.toThrow(/Input "version"/);
    await expect(exec(baseEnv({ INPUT_FAIL_ON: "severe" }))).rejects.toThrow(/Input "fail-on"/);
    await expect(exec(baseEnv({ INPUT_PATH: "nope" }))).rejects.toThrow(/Input "path" does not exist/);
  });

  it("parses list and boolean inputs", () => {
    expect(action.parseList("a\n\n# c\n  b  \r\n")).toEqual(["a", "b"]);
    expect(action.parseBool("TRUE", false)).toBe(true);
    expect(action.parseBool("", true)).toBe(true);
    expect(action.parseBool("no", true)).toBe(false);
    expect(action.VERSION_PATTERN.test("0.4.0")).toBe(true);
    expect(action.VERSION_PATTERN.test("latest")).toBe(true);
  });

  describe("action.yml and workflows", () => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const yaml = require("js-yaml");
    const root = path.resolve(__dirname, "../../..");
    const load = (rel: string) => yaml.load(fs.readFileSync(path.join(root, rel), "utf8"));

    it("action.yml is valid and wires every input the script reads", () => {
      const definition = load("action.yml");
      expect(definition.runs.using).toBe("composite");
      const source = fs.readFileSync(path.join(root, "action/run.js"), "utf8");
      const readByScript = [...source.matchAll(/env\.INPUT_([A-Z_]+)/g)].map((m) => (m[1] ?? "").toLowerCase().replace(/_/g, "-"));
      for (const name of new Set(readByScript)) expect(Object.keys(definition.inputs)).toContain(name);
      const scanStep = definition.runs.steps.find((step: { id?: string }) => step.id === "scan");
      for (const name of Object.keys(definition.inputs)) {
        expect(scanStep.env[`INPUT_${name.toUpperCase().replace(/-/g, "_")}`]).toBe(`\${{ inputs.${name} }}`);
      }
    });

    it("never interpolates inputs into shell text", () => {
      const definition = load("action.yml");
      for (const step of definition.runs.steps) {
        if (typeof step.run === "string") expect(step.run).not.toMatch(/\$\{\{\s*inputs\./);
      }
    });

    it("the repository's own workflows parse", () => {
      for (const file of ["security.yml", "ci.yml", "publish.yml"]) {
        expect(load(`.github/workflows/${file}`).jobs).toBeDefined();
      }
    });
  });
});
