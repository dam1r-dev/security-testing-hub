import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { collectPackages, compareVersions, jarLibraries, osvFindings, osvResults, Package } from "../src/commands/osv";

// `scan --audit` for Go, Python, PHP, Rust, Ruby and Java: OSV.dev is replaced by a fixed report, so no test touches the network.

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));

function project(files: Record<string, string | Buffer>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sh-osv-"));
  dirs.push(dir);
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

/** A zip with STORED entries: enough for a Spring Boot jar with nested jars. */
function zip(entries: Record<string, Buffer | string>): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const [name, content] of Object.entries(entries)) {
    const data = Buffer.isBuffer(content) ? content : Buffer.from(content);
    const nameBuf = Buffer.from(name);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, nameBuf, data);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + data.length;
  }
  const centralDir = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(Object.keys(entries).length, 8);
  end.writeUInt16LE(Object.keys(entries).length, 10);
  end.writeUInt32LE(centralDir.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, centralDir, end]);
}

describe("collectPackages", () => {
  it("reads go.mod (with the Go version for the standard library), requirements, lock files and composer", () => {
    const dir = project({
      "go.mod": "module x\n\ngo 1.22.1\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgolang.org/x/net v0.17.0 // indirect\n)\nrequire github.com/a/b v2.0.0+incompatible\n",
      "requirements.txt": "Django==4.2.0\nrequests>=2.0\nflask[async]==2.2.0  # web\n# pinned==1.0\n",
      "requirements-dev.txt": "pytest==7.0.0\n",
      "poetry.lock": '[[package]]\nname = "jinja2"\nversion = "3.1.2"\n',
      "composer.lock": JSON.stringify({ packages: [{ name: "laravel/framework", version: "v10.0.0" }, { name: "x/dev", version: "dev-main" }] }, null, 2),
      "Cargo.lock": '[[package]]\nname = "hyper"\nversion = "0.14.10"\n',
      "Gemfile.lock": "GEM\n  specs:\n    rails (7.0.0)\n      actionpack (= 7.0.0)\n",
    });
    const found = collectPackages(dir).packages.map((p) => `${p.ecosystem} ${p.name}@${p.version}:${path.basename(p.file)}:${p.line}`);
    expect(found).toEqual(
      expect.arrayContaining([
        "Go stdlib@1.22.1:go.mod:3",
        "Go github.com/gin-gonic/gin@1.9.0:go.mod:6",
        "Go golang.org/x/net@0.17.0:go.mod:7",
        "Go github.com/a/b@2.0.0+incompatible:go.mod:9",
        "PyPI Django@4.2.0:requirements.txt:1",
        "PyPI flask@2.2.0:requirements.txt:3",
        "PyPI jinja2@3.1.2:poetry.lock:1",
        "Packagist laravel/framework@10.0.0:composer.lock:4",
        "crates.io hyper@0.14.10:Cargo.lock:1",
        "RubyGems rails@7.0.0:Gemfile.lock:3",
      ]),
    );
    expect(found.some((f) => /requests|pytest|x\/dev|pinned|actionpack/.test(f))).toBe(false);
  });

  it("reads versions written in pom.xml and says what it cannot see without a built jar", () => {
    const dir = project({
      "pom.xml": [
        "<project>",
        "  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.3.5</version></parent>",
        "  <properties><jjwt.version>0.11.2</jjwt.version></properties>",
        "  <dependencies>",
        "    <dependency><groupId>io.jsonwebtoken</groupId><artifactId>jjwt-api</artifactId><version>${jjwt.version}</version></dependency>",
        "    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>",
        "    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency>",
        "  </dependencies>",
        "</project>",
      ].join("\n"),
    });
    const { packages, notes } = collectPackages(dir);
    expect(packages.map((p) => `${p.name}@${p.version}:${p.line}`)).toEqual(["org.springframework.boot:spring-boot@3.3.5:2", "io.jsonwebtoken:jjwt-api@0.11.2:5"]);
    expect(notes.join(" ")).toContain("1 Maven dependencies take their version from the parent");
  });

  it("reads every library inside a built Spring Boot jar, from pom.properties or the file name", () => {
    const jackson = zip({ "META-INF/maven/com.fasterxml.jackson.core/jackson-databind/pom.properties": "groupId=com.fasterxml.jackson.core\nartifactId=jackson-databind\nversion=2.17.2\n" });
    const tomcat = zip({ "org/apache/catalina/Server.class": "x" }); // built without Maven: no pom.properties
    const unknown = zip({ "a.class": "x" });
    const app = zip({
      "BOOT-INF/lib/jackson-databind-2.17.2.jar": jackson,
      "BOOT-INF/lib/tomcat-embed-core-10.1.31.jar": tomcat,
      "BOOT-INF/lib/some-private-lib-1.0.jar": unknown,
      "BOOT-INF/classes/App.class": "x",
    });
    const dir = project({ "pom.xml": "<project><dependencies><dependency><groupId>a</groupId><artifactId>jackson-databind</artifactId></dependency></dependencies></project>", "target/app-1.0.jar": app });
    expect(jarLibraries(path.join(dir, "target", "app-1.0.jar"))).toEqual([
      { name: "com.fasterxml.jackson.core:jackson-databind", version: "2.17.2" },
      { name: "org.apache.tomcat.embed:tomcat-embed-core", version: "10.1.31" },
    ]);
    const { packages, notes } = collectPackages(dir);
    expect(packages.map((p) => p.name)).toEqual(["com.fasterxml.jackson.core:jackson-databind", "org.apache.tomcat.embed:tomcat-embed-core"]);
    expect(notes.join(" ")).not.toContain("take their version from the parent");
  });
});

describe("dependency folders", () => {
  it("finds manifests in backend/ and frontend/ folders, skips node_modules and vendor, and says when versions are not pinned", () => {
    const dir = project({
      "backend/requirements.txt": "fastapi\nuvicorn>=0.20\nsqlalchemy==2.0.0\n",
      "backend/app/sub/deeper/go.mod": "module too/deep\nrequire a.b/c v1.0.0\n",
      "services/api/go.mod": "module x\nrequire github.com/gin-gonic/gin v1.9.0\n",
      "frontend/node_modules/x/go.mod": "module hidden\nrequire a.b/c v1.0.0\n",
      "lab/pyproject.toml": "[project]\nname = 'x'\n",
    });
    const { packages, notes } = collectPackages(dir);
    expect(packages.map((p) => `${p.name}@${p.version}`).sort()).toEqual(["github.com/gin-gonic/gin@1.9.0", "sqlalchemy@2.0.0"]);
    expect(notes).toEqual(
      expect.arrayContaining([
        expect.stringContaining("--audit (backend): requirements.txt lists 2 package(s) without an exact version"),
        expect.stringContaining("--audit (lab): pyproject.toml has no lock file"),
      ]),
    );
  });
});

describe("osvFindings", () => {
  const pkg = (name: string, version: string, ecosystem: Package["ecosystem"] = "Maven"): Package => ({ ecosystem, name, version, file: "/p/pom.xml", line: 3 });

  it("one finding per vulnerable package: worst severity, aliases counted once, the version that fixes all", () => {
    const packages = [pkg("org.apache.tomcat.embed:tomcat-embed-core", "10.1.31"), pkg("com.h2database:h2", "2.2.224")];
    const affected = (fixed: string[]) => [{ package: { name: "org.apache.tomcat.embed:tomcat-embed-core" }, ranges: [{ events: [{ introduced: "0" }, ...fixed.map((f) => ({ fixed: f }))] }] }];
    const report = JSON.stringify({
      results: [{ vulns: [{ id: "GHSA-1" }, { id: "CVE-1" }, { id: "GHSA-2" }] }, {}],
      vulns: {
        "GHSA-1": { id: "GHSA-1", aliases: ["CVE-1"], summary: "Security constraints not applied", database_specific: { severity: "CRITICAL" }, affected: affected(["9.0.98", "10.1.34", "11.0.2"]) },
        "CVE-1": { id: "CVE-1", summary: "duplicate" },
        "GHSA-2": { id: "GHSA-2", summary: "DoS", database_specific: { severity: "MODERATE" }, affected: affected(["10.1.40"]) },
      },
    });
    const { findings } = osvFindings(packages, report);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("critical");
    expect(findings[0]?.message).toContain("org.apache.tomcat.embed:tomcat-embed-core@10.1.31 has 2 known vulnerabilities (1 critical)");
    expect(findings[0]?.message).toContain("Security constraints not applied");
    expect(findings[0]?.message).not.toContain("duplicate");
    expect(findings[0]?.message).toContain("The lowest version that fixes all of them is 10.1.40");
    expect(findings[0]?.location).toMatchObject({ file: "/p/pom.xml", startLine: 3 });
  });

  it("names the Go standard library and copes with advisories without severity or fix", () => {
    const report = JSON.stringify({ results: [{ vulns: [{ id: "GO-2024-1" }] }], vulns: { "GO-2024-1": { id: "GO-2024-1", summary: "net/http: smuggling" } } });
    const [finding] = osvFindings([pkg("stdlib", "1.22.1", "Go")], report).findings;
    expect(finding?.severity).toBe("medium");
    expect(finding?.message).toContain("Go 1.22.1 (standard library) has a known vulnerability: net/http: smuggling");
    expect(finding?.message).toContain("No fixed version is published yet");
  });

  it("reports an OSV error instead of a clean result", () => {
    expect(osvFindings([pkg("a:b", "1")], JSON.stringify({ error: "OSV answered 503" })).error).toBe("OSV answered 503");
    expect(osvFindings([pkg("a:b", "1")], "not json").error).toBeDefined();
  });

  it("orders versions numerically", () => {
    expect(compareVersions("10.1.40", "10.1.9")).toBeGreaterThan(0);
    expect(compareVersions("2.0.0-rc1", "2.0.0")).toBeLessThan(0);
    expect(compareVersions("1.2", "1.2.0")).toBeLessThan(0);
  });
});

describe("osvResults", () => {
  it("sends only names, versions and ecosystems, and groups findings by file", () => {
    const dir = project({ "requirements.txt": "Django==4.2.0\n" });
    let sent: unknown;
    const { results, checked } = osvResults(dir, (queries) => {
      sent = queries;
      return JSON.stringify({ results: [{ vulns: [{ id: "GHSA-d" }] }], vulns: { "GHSA-d": { id: "GHSA-d", summary: "SQL injection", database_specific: { severity: "HIGH" } } } });
    });
    expect(sent).toEqual([{ package: { name: "Django", ecosystem: "PyPI" }, version: "4.2.0" }]);
    expect(checked).toBe(1);
    expect(results).toHaveLength(1);
    expect(results[0]?.file).toBe(path.join(dir, "requirements.txt"));
    expect(results[0]?.findings[0]?.severity).toBe("high");
  });

  it("does not call OSV.dev when there is nothing to check, and warns when it is unreachable", () => {
    const query = jest.fn(() => "{}");
    expect(osvResults(project({ "README.md": "x" }), query)).toMatchObject({ results: [], checked: 0 });
    expect(query).not.toHaveBeenCalled();
    const offline = osvResults(project({ "go.mod": "module x\nrequire a.b/c v1.0.0\n" }), () => {
      throw new Error("getaddrinfo ENOTFOUND api.osv.dev");
    });
    expect(offline.warnings.join(" ")).toContain("could not reach OSV.dev (getaddrinfo ENOTFOUND api.osv.dev)");
  });
});
