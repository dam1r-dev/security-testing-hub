import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { scanPath } from "../src";

jest.setTimeout(60_000);

// built at run time so the repository never holds a token-shaped string
const NPM_TOKEN = ["npm", "abcdefghijklmnop0123"].join("_");

function project(files: Record<string, string[]>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hub-ci-"));
  for (const [name, lines] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), lines.join("\n") + "\n");
  }
  return dir;
}

function hits(dir: string): Array<{ rule: string; file: string; line: number; severity: string }> {
  return scanPath(dir, { config: false }).results.flatMap((r) =>
    r.findings.map((f) => ({ rule: f.ruleId, file: path.basename(r.file), line: f.location.startLine, severity: f.severity })),
  );
}

describe("insecure-ci-workflow (GitHub Actions)", () => {
  it("finds script injection, pwn requests, write-all, unpinned actions, curl | sh and muted security checks", () => {
    const dir = project({
      ".github/workflows/pr.yml": [
        "on: pull_request_target", //                                           1
        "permissions: write-all", //                                            2
        "jobs:",
        "  build:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4", //                                 7
        '        with: { ref: "${{ github.event.pull_request.head.sha }}" }', // 8
        '      - run: echo "${{ github.event.pull_request.title }}"', //       9
        "      - name: greet",
        "        run: |",
        "          npm ci",
        '          echo "branch ${{ github.head_ref }}"', //                    13
        "      - uses: actions/github-script@v7",
        "        with:",
        "          script: |",
        "            console.log(`${{ github.event.comment.body }}`)", //       17
        "      - run: semgrep scan --error",
        "        continue-on-error: true", //                                   19
        "      - run: curl -sSL https://example.com/install.sh | sudo bash", // 20
        "      - uses: someone/deploy-action@main", //                          21
        "      - uses: aquasecurity/trivy-action@0.24.0", //                    22
        "      - uses: docker/login-action@0123456789abcdef0123456789abcdef01234567", // pinned: fine
        "      - uses: ./.github/actions/local", //                             local: fine
      ],
    });
    expect(hits(dir)).toEqual([
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 2, severity: "medium" },
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 8, severity: "critical" },
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 9, severity: "critical" },
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 13, severity: "critical" },
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 17, severity: "critical" },
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 19, severity: "low" },
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 20, severity: "medium" },
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 21, severity: "medium" },
      { rule: "insecure-ci-workflow", file: "pr.yml", line: 22, severity: "low" },
    ]);
  });

  it("rates injection on a plain pull_request high, and stays quiet on the safe patterns", () => {
    const dir = project({
      ".github/workflows/ci.yml": [
        "on: [pull_request, push]",
        "permissions:",
        "  contents: read",
        "jobs:",
        "  test:",
        "    runs-on: ubuntu-latest",
        "    if: ${{ github.event.pull_request.title != 'wip' }}", // an expression in if: is not run as code
        "    steps:",
        "      - uses: actions/checkout@v4", // a plain pull_request checkout is fine
        "      - name: safe",
        "        env:",
        "          TITLE: ${{ github.event.pull_request.title }}",
        '        run: echo "$TITLE" && echo "${{ github.sha }} ${{ inputs.name }}"',
        "      - run: npm audit --audit-level=high",
        '      - run: echo "${{ github.event.issue.title }}"', // 15
      ],
      ".github/workflows/README.md": ["not a workflow"],
    });
    expect(hits(dir)).toEqual([{ rule: "insecure-ci-workflow", file: "ci.yml", line: 15, severity: "high" }]);
  });

  it("ignores pull request text in workflows no outsider can trigger, and rates reusable workflows medium", () => {
    const dir = project({
      ".github/workflows/release.yml": ["on: push", "jobs:", "  a:", "    steps:", '      - run: echo "${{ github.event.head_commit.message }}"'],
      ".github/workflows/reusable.yml": ["on:", "  workflow_call: {}", "jobs:", "  a:", "    steps:", '      - run: git diff origin/${{ github.head_ref }}'],
    });
    expect(hits(dir)).toEqual([{ rule: "insecure-ci-workflow", file: "reusable.yml", line: 6, severity: "medium" }]);
  });

  it("is silenced by a # security-hub-ignore comment", () => {
    const dir = project({
      ".github/workflows/ci.yml": ["on: push", "jobs:", "  a:", "    steps:", "      # security-hub-ignore insecure-ci-workflow -- vendor action, reviewed", "      - uses: someone/thing@v1"],
    });
    expect(hits(dir)).toEqual([]);
  });
});

describe("insecure-container (Dockerfile)", () => {
  it("finds a root user, unpinned base images, secrets in ENV / ARG and curl | sh", () => {
    const dir = project({
      Dockerfile: [
        "FROM node AS build", //                                     1 no tag
        "ARG NPM_TOKEN=" + NPM_TOKEN, //                              2 secret
        "RUN curl -fsSL https://get.example.sh | sh", //              3
        "FROM node:latest", //                                       4 latest + root (no USER)
        "ENV NODE_ENV=production JWT_SECRET=s3cr3t-value-123", //    5 secret
        "COPY --from=build /app /app",
        'CMD ["node", "/app/server.js"]',
      ],
    });
    const found = hits(dir);
    expect(found).toEqual(
      expect.arrayContaining([
        { rule: "insecure-container", file: "Dockerfile", line: 1, severity: "low" },
        { rule: "hardcoded-secret", file: "Dockerfile", line: 2, severity: "high" },
        { rule: "insecure-container", file: "Dockerfile", line: 3, severity: "low" },
        { rule: "insecure-container", file: "Dockerfile", line: 4, severity: "low" },
        { rule: "insecure-container", file: "Dockerfile", line: 4, severity: "medium" },
        { rule: "hardcoded-secret", file: "Dockerfile", line: 5, severity: "high" },
      ]),
    );
    expect(found).toHaveLength(6);
    const report = JSON.stringify(scanPath(dir, { config: false }));
    expect(report).not.toContain("s3cr3t-value-123");
    expect(report).not.toContain(NPM_TOKEN);
  });

  it("accepts a pinned, non-root image and skips development Dockerfiles", () => {
    const dir = project({
      Dockerfile: [
        "FROM maven:3.9-eclipse-temurin-21 AS build",
        "ARG APP_VERSION=1.0",
        "FROM eclipse-temurin:21-jre@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "ENV JWT_SECRET=${JWT_SECRET}",
        "RUN useradd --system app",
        "USER app",
      ],
      "api/Dockerfile": ["FROM gcr.io/distroless/nodejs22-debian12:nonroot", "COPY . /app"],
      "Dockerfile.dev": ["FROM node", "RUN curl https://x.sh | sh"],
    });
    expect(hits(dir)).toEqual([]);
  });

  it("knows images that drop root themselves, web servers with unprivileged workers, gosu and inherited stages", () => {
    const dir = project({
      "db/Dockerfile": ["FROM postgres:16", "COPY init.sql /docker-entrypoint-initdb.d/"],
      "app/Dockerfile": ["FROM python:3.12", "USER app", "USER root", "RUN apt-get install -y gosu", 'ENTRYPOINT ["/entrypoint"]'],
      "docs/Dockerfile": ["FROM python:3.12-slim AS base", "RUN useradd app", "USER app", "FROM base AS production", "COPY . /app"],
      "web/Dockerfile": ["FROM node:22 AS build", "FROM nginx:1.27-alpine", "COPY --from=build /app/dist /usr/share/nginx/html"],
    });
    expect(hits(dir)).toEqual([{ rule: "insecure-container", file: "Dockerfile", line: 2, severity: "low" }]); // nginx: low, the rest clean
  });

  it("reports USER root even when set explicitly at the end", () => {
    const dir = project({ Dockerfile: ["FROM python:3.12-slim", "USER app", "RUN pip install x", "USER root"] });
    expect(hits(dir)).toEqual([{ rule: "insecure-container", file: "Dockerfile", line: 4, severity: "medium" }]);
  });
});
