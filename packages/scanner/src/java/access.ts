import * as fs from "fs";
import * as path from "path";
import { ParsedFile, parseFile } from "../parsers/ast-parser";
import { SyntaxNode, findNodes, snippet, toLocation } from "../parsers/utils";
import { ProjectContext } from "../taint/project";
import { Finding, Severity, VulnerabilityType } from "../types";
import { callInfo } from "./engine";
import { JavaProject } from "./project";

/**
 * Access control in Spring controllers: an id from the URL used without an ownership check (IDOR), an admin controller that no rule
 * limits to a role, a database entity with a password or personal number sent to the client, a request body copied onto an entity
 * (mass assignment) and a password check with no limit on attempts. These are heuristics: they look for the check and report when none is
 * visible in the method, its annotations, the helper it calls or the Spring Security rules. A check done elsewhere (a filter, an
 * interceptor, an aspect) is not seen.
 */

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_FILES = 3000;
const SKIPPED = new Set(["node_modules", "target", "build", "out", "bin", "generated", "generated-sources", "test"]);

const SENSITIVE_FIELD = /^(?:password(?:Hash|Digest|Salt)?|passwd|pwd(?:Hash)?|hashedPassword|salt|iin|ssn|nationalId|cvv|cardNumber|(?:totp|otp|mfa|client|api)Secret|apiKey|resetToken|refreshToken)$/i;
const AUTHORIZATION_ANNOTATION = /@(?:PreAuthorize|PostAuthorize|PreFilter|PostFilter|Secured|RolesAllowed)\b/;
// Something that ties the request to the person who sent it, or checks what they may do.
const CALLER_CHECK = /Principal\b|Authentication\b|SecurityContextHolder|\bcurrent(?:User)?\w*\s*[.(]|loggedIn\w*|\.getRole\(|hasRole|hasAuthority|isAdmin|isOwner|getOwner|ownerId|canAccess|checkAccess|authoriz|permission|AccessDenied|FORBIDDEN|ByIdAnd(?:Owner|User)/i;
const ADMIN_RULE = /admin[^"\n]*"[^;.]*?\)\s*\.\s*(?:hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|denyAll|access)\s*\(|anyRequest\(\)\s*\.\s*(?:hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|denyAll)\s*\(/i;
const RATE_LIMIT = /rate.?limit|bucket4j|LoginAttempt|failed.?(?:login.?)?attempts|TOO_MANY_REQUESTS|tooManyRequests|lock(?:ed)?Until|accountLocked|resilience4j/i;
const LOGIN_PATH = /\/(?:log-?in|sign-?in|authenticate|otp|verify-?(?:code|otp|pin))\b/i;
const DATA_TYPE = /(?:Repository|Repo|Dao|DAO|Service|Mapper|EntityManager)(?:<.*>)?$/;
const DATA_CALL = /^(?:find|get|read|load|fetch|query|delete|remove|update)/i;
const COMMENTS = /\/\*[\s\S]*?\*\/|(?<![:"])\/\/[^\n]*/g;

interface Facts {
  springSecurity: boolean;
  adminRule: boolean;
  rateLimit: boolean;
  /** Entity class name -> its sensitive fields that Jackson would serialise. */
  entities: Map<string, string[]>;
}

const cache = new WeakMap<ProjectContext, Facts>();

function modifiersOf(node: SyntaxNode): string {
  return node.namedChildren.find((c) => c.type === "modifiers")?.text ?? "";
}

function readEntity(text: string, file: string, facts: Facts): void {
  const parsed = parseFile(file, text);
  if (!parsed) return;
  for (const type of findNodes(parsed.tree.rootNode, (n) => n.type === "class_declaration")) {
    const annotations = modifiersOf(type);
    if (!/@(?:Entity|Document)\b/.test(annotations)) continue;
    const ignored = /@JsonIgnoreProperties\s*\(([^)]*)\)/.exec(annotations)?.[1] ?? "";
    const members = type.childForFieldName("body")?.namedChildren ?? [];
    const fields: string[] = [];
    for (const field of members.filter((m) => m.type === "field_declaration")) {
      const name = field.childForFieldName("declarator")?.childForFieldName("name")?.text ?? "";
      if (!SENSITIVE_FIELD.test(name) || ignored.includes(`"${name}"`) || /@JsonIgnore\b|WRITE_ONLY|\btransient\b|\bstatic\b/.test(modifiersOf(field))) continue;
      const getter = `get${name.charAt(0).toUpperCase()}${name.slice(1)}`;
      if (members.some((m) => m.type === "method_declaration" && m.childForFieldName("name")?.text === getter && /@JsonIgnore\b|WRITE_ONLY/.test(modifiersOf(m)))) continue;
      fields.push(name);
    }
    facts.entities.set(type.childForFieldName("name")?.text ?? "", fields);
  }
}

/** What the whole project says about security, read once per scan. */
function factsOf(context: ProjectContext): Facts {
  const known = cache.get(context);
  if (known) return known;
  const facts: Facts = { springSecurity: false, adminRule: false, rateLimit: false, entities: new Map() };
  cache.set(context, facts);
  let files = 0;
  const visit = (dir: string, depth: number): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true }) as fs.Dirent[];
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (depth < 16 && !SKIPPED.has(entry.name) && !entry.name.startsWith(".")) visit(full, depth + 1);
      } else if (files < MAX_FILES && /\.java$|^pom\.xml$|^build\.gradle(?:\.kts)?$/.test(entry.name)) {
        files++;
        let text: string;
        try {
          if (fs.statSync(full).size > MAX_FILE_BYTES) continue;
          text = fs.readFileSync(full, "utf8");
        } catch {
          continue;
        }
        // a comment about a check is not a check
        const code = text.replace(COMMENTS, "");
        if (RATE_LIMIT.test(code)) facts.rateLimit = true;
        if (!entry.name.endsWith(".java")) continue;
        if (/SecurityFilterChain|WebSecurityConfigurerAdapter|SecurityWebFilterChain|@EnableWebSecurity/.test(code)) facts.springSecurity = true;
        if (ADMIN_RULE.test(code)) facts.adminRule = true;
        if (/@(?:Entity|Document)\b/.test(code)) readEntity(text, full, facts);
      }
    }
  };
  visit(context.root, 0);
  return facts;
}

interface Mapping {
  verb: string;
  paths: string;
}

function mappingOf(modifiers: string): Mapping | undefined {
  const match = /@(Get|Post|Put|Patch|Delete|Request)Mapping\b(?:\s*\(([^)]*)\))?/.exec(modifiers);
  if (!match) return undefined;
  const args = match[2] ?? "";
  const verb = match[1] === "Request" ? (/RequestMethod\.(\w+)/.exec(args)?.[1] ?? "ANY") : (match[1] as string).toUpperCase();
  const first = /^\s*(?:(?:value|path)\s*=\s*)?\{?\s*"([^"]*)"/.exec(args) ?? /(?:value|path)\s*=\s*\{?\s*"([^"]*)"/.exec(args);
  return { verb, paths: first?.[1] ?? "" };
}

/** Names declared in `scope` (fields, parameters, local variables) -> their type as written. */
function declaredTypes(scope: SyntaxNode, into: Map<string, string>): Map<string, string> {
  for (const node of findNodes(scope, (n) => n.type === "formal_parameter" || n.type === "local_variable_declaration" || n.type === "field_declaration")) {
    const type = node.childForFieldName("type")?.text ?? "";
    const name = (node.childForFieldName("name") ?? node.childForFieldName("declarator")?.childForFieldName("name"))?.text;
    if (name) into.set(name, type);
  }
  return into;
}

export function accessFindings(parsed: ParsedFile, filePath: string, context: ProjectContext): Finding[] {
  const text = parsed.sourceCode;
  if (!/@(?:RestController|Controller)\b/.test(text)) return [];
  const facts = factsOf(context);
  const project = JavaProject.of(context);
  const findings: Finding[] = [];
  const report = (ruleId: VulnerabilityType, severity: Severity, node: SyntaxNode, source: string, message: string): void => {
    findings.push({ ruleId, severity, confidence: "medium", message, location: toLocation(node, filePath), sourceSnippet: source, sinkSnippet: snippet(node, text) });
  };
  const sensitive = (type: string): boolean => (facts.entities.get(type)?.length ?? 0) > 0;

  for (const type of findNodes(parsed.tree.rootNode, (n) => n.type === "class_declaration")) {
    const classModifiers = modifiersOf(type);
    if (!/@(?:RestController|Controller)\b/.test(classModifiers)) continue;
    const members = type.childForFieldName("body")?.namedChildren ?? [];
    const fields = new Map<string, string>();
    for (const field of members.filter((m) => m.type === "field_declaration")) {
      const name = field.childForFieldName("declarator")?.childForFieldName("name")?.text;
      if (name) fields.set(name, field.childForFieldName("type")?.text ?? "");
    }
    const basePath = mappingOf(classModifiers)?.paths ?? "";
    let adminReported = false;

    for (const method of members.filter((m) => m.type === "method_declaration")) {
      const modifiers = modifiersOf(method);
      const mapping = mappingOf(modifiers);
      const methodBody = method.childForFieldName("body");
      if (!mapping || !methodBody) continue;
      const route = `${basePath}${mapping.paths}`;
      const types = declaredTypes(method, new Map(fields));
      const parameters = method.childForFieldName("parameters")?.namedChildren.filter((c) => c.type === "formal_parameter") ?? [];
      const calls = findNodes(methodBody, (n) => n.type === "method_invocation");
      const annotated = AUTHORIZATION_ANNOTATION.test(`${classModifiers} ${modifiers}`);
      const code = `${method.childForFieldName("parameters")?.text ?? ""} ${methodBody.text.replace(COMMENTS, "")}`;
      const admin = /\/admin\b/i.test(route);

      // an admin route that nothing limits to a role
      if (admin && !adminReported && facts.springSecurity && !facts.adminRule && !annotated && !/\.getRole\(|hasRole|hasAuthority|isAdmin/.test(code)) {
        adminReported = true;
        report("broken-access-control", "high", method, route, `The admin route ${route} is not limited to a role: there is no @PreAuthorize / @Secured on it and no hasRole(...) rule for it in the Spring Security configuration, so any signed-in user can call it. Add requestMatchers("/admin/**").hasRole("ADMIN") (with your path) and @PreAuthorize("hasRole('ADMIN')") on the controller.`);
      }

      // IDOR: /things/{id} read or changed without looking at who asks
      if (!admin && facts.springSecurity && !annotated && !CALLER_CHECK.test(code) && !/^\/?(?:api\/)?public\b/i.test(route)) {
        const ids = parameters
          .filter((p) => /@PathVariable\b/.test(modifiersOf(p)))
          .map((p) => p.childForFieldName("name")?.text ?? "")
          .filter((name) => /id$/i.test(name));
        for (const call of calls) {
          const info = callInfo(call);
          if (!info || !DATA_CALL.test(info.name)) continue;
          if (!DATA_TYPE.test(types.get(info.receiver.replace(/^this\./, "")) ?? "")) continue;
          const id = ids.find((name) => info.args.some((a) => a.text === name));
          if (!id) continue;
          const helper = project.resolve(call, filePath);
          if (helper && (CALLER_CHECK.test(helper.fn.text) || AUTHORIZATION_ANNOTATION.test(helper.fn.text))) continue;
          report("idor", "high", call, id, `\`${id}\` comes from the URL (${route}) and is used to read or change a record, and the method never looks at who is asking. A signed-in user can change the number and reach other people's data. Compare the record's owner with the current user (or use @PreAuthorize) and answer 403 otherwise.`);
          break;
        }
      }

      // a whole entity, with its password hash or personal number, sent to the client
      const returned = method.childForFieldName("type")?.text ?? "";
      let leaked = (returned.match(/\w+/g) ?? []).find(sensitive);
      let leakNode: SyntaxNode = method;
      if (!leaked) {
        for (const call of calls) {
          const info = callInfo(call);
          if (!info) continue;
          const answers = (info.receiver === "Map" && info.name === "of") || (/^ResponseEntity\b/.test(info.receiver) && /^(?:ok|body)$/.test(info.name));
          if (!answers) continue;
          const value = info.args.map((a) => types.get(a.text) ?? "").find(sensitive);
          if (value) {
            leaked = value;
            leakNode = call;
            break;
          }
        }
      }
      if (leaked) {
        const names = (facts.entities.get(leaked) ?? []).join(", ");
        report("sensitive-data-exposure", "high", leakNode, leaked, `The entity ${leaked} is sent to the client as it is, including ${names}. Return a DTO with only the fields the screen needs (or mark those fields @JsonIgnore).`);
      }

      // mass assignment: every field of the request lands on a stored object
      const bodies = parameters.filter((p) => /@RequestBody\b/.test(modifiersOf(p)));
      const bodyNames = bodies.map((p) => p.childForFieldName("name")?.text ?? "");
      const isEntity = (name: string | undefined): boolean => facts.entities.has(types.get(name ?? "") ?? "");
      for (const call of bodies.length > 0 ? calls : []) {
        const info = callInfo(call);
        if (!info) continue;
        const updating = info.name === "readerForUpdating" && isEntity(info.args[0]?.text);
        const copying = info.name === "copyProperties" && info.receiver === "BeanUtils" && info.args.length === 2 && info.args.some((a) => bodyNames.includes(a.text)) && info.args.some((a) => isEntity(a.text));
        const saving = /^(?:save|saveAndFlush|persist|merge)$/.test(info.name) && bodyNames.includes(info.args[0]?.text ?? "") && isEntity(info.args[0]?.text);
        if (updating || copying || saving) {
          report("mass-assignment", "high", call, bodyNames.join(", "), "Fields sent by the client are copied straight onto a database entity, so a request can set fields the form never shows (a role, an owner, a balance). Accept a DTO with only the editable fields and copy them one by one.");
          break;
        }
      }

      // a password check anyone can repeat as fast as they like
      if (mapping.verb === "POST" && LOGIN_PATH.test(route) && !facts.rateLimit && calls.some((c) => /^(?:matches|authenticate|checkpw)$/.test(callInfo(c)?.name ?? ""))) {
        report("missing-rate-limit", "medium", method, route, `The sign-in endpoint ${route} checks passwords and the project shows no limit on failed attempts, so passwords can be guessed by a script. Count failures per account and address and answer 429 after a few (or limit it at the gateway).`);
      }
    }
  }
  return findings;
}
