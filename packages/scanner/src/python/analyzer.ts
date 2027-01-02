import { checkBudgetNow } from "../budget";
import { ParsedFile, SupportedLanguage } from "../parsers/ast-parser";
import { SyntaxNode, findNodes, snippet, toLocation } from "../parsers/utils";
import { isFixturePath } from "../analyzers/hardcoded-secret";
import { findKnownSecrets, isDemoLogin, isPlaceholder, isSensitiveName, isSigningSecretName, looksLikeSecret, normalizeName, redact } from "../secrets/detect";
import { envFallbackFindings } from "../secrets/fallback";
import { Finding } from "../types";
import { Analyzer } from "../analyzers/base-analyzer";
import { ProjectContext } from "../taint/project";
import { calleeText, callArguments, carriedBy, DECODES, Origin, trackTaint, withSlashes } from "./engine";
import { findTemplate, jinjaUnsafeUse } from "../templates";
import { massAssignments } from "./mass";
import { PythonProject, argumentFor } from "./project";
import { decoratorsOf, originsOf } from "./origins";
import { djangoUrlParams } from "./django-urls";
import { hardeningFindings } from "./hardening";
import { exposureFindings } from "./exposure";
import { databaseNames, databaseSource } from "./stored";
import { HTML_IN_STRING, XSS_RETURN_MESSAGE, sinksOf } from "./sinks";
import { llmPromptSinks, pythonLlmFindings } from "./llm";
import { paymentSinks } from "./payments";

/**
 * The Python rules (Flask, FastAPI, Django) in one analyzer: data flow from the request into SQL, shell, `eval`, deserialization, file
 * paths, outgoing requests, redirects and HTML (engine.ts, sinks.ts), plus the checks that need no data flow: debug mode left on,
 * `csrf_exempt`, a JWT decoded without verification, and secrets written in the code.
 *
 * Data flows through a helper defined in the same file (`def find_user(name): cursor.execute(f"...{name}")`) are followed one call
 * deep. Helpers in other files are not (yet): a value handed to them is not followed.
 */

const DEVELOPMENT_FILE = /(?:^|[/\\_.-])(?:dev|develop|development|local|test|tests|testing|ci|debug)(?:[/\\_.-]|$)/i;

const ROTATE =
  "Treat it as already leaked: revoke / rotate it now (removing the line is not enough: it stays in the git history), " +
  "then load the new value from an environment variable (os.environ[\"NAME\"]) or a secret manager.";

function strippedString(node: SyntaxNode): string | undefined {
  if (node.type !== "string") return undefined;
  if (node.namedChildren.some((c) => c.type === "interpolation")) return undefined; // an f-string with values in it: not a literal
  const text = node.text;
  const match = /^[rRbBuU]*("""|'''|"|')([\s\S]*)\1$/.exec(text);
  return match ? (match[2] as string) : undefined;
}

function assignedName(literal: SyntaxNode): string | undefined {
  const parent = literal.parent;
  if (!parent) return undefined;
  if (parent.type === "assignment" && parent.childForFieldName("right")?.id === literal.id) {
    const left = parent.childForFieldName("left");
    if (left?.type === "identifier") return left.text;
    if (left?.type === "attribute") return left.childForFieldName("attribute")?.text;
    if (left?.type === "subscript") {
      const key = left.childForFieldName("subscript");
      return key?.type === "string" ? strippedString(key) : undefined;
    }
  }
  if (parent.type === "keyword_argument" && parent.childForFieldName("value")?.id === literal.id) return parent.childForFieldName("name")?.text;
  if (parent.type === "pair" && parent.childForFieldName("value")?.id === literal.id) {
    const key = parent.childForFieldName("key");
    return key?.type === "string" ? strippedString(key) : key?.text;
  }
  return undefined;
}

const TEMPLATE_CALL = /^(?:render_template|flask\.render_template|render|render_to_response|render_to_string|TemplateResponse|stream_template)$/;

/** The values handed to a template as its context: keyword arguments (Flask), or a dict literal (Django), possibly held in a variable. */
function templateContext(call: SyntaxNode, fn: SyntaxNode): Array<{ key: string; value: SyntaxNode }> {
  const out: Array<{ key: string; value: SyntaxNode }> = [];
  const { positional, keywords } = callArguments(call);
  for (const [key, value] of keywords) out.push({ key, value });
  const dictionaryOf = (node: SyntaxNode | undefined): SyntaxNode | undefined => {
    if (!node) return undefined;
    if (node.type === "dictionary") return node;
    if (node.type !== "identifier") return undefined;
    const assignment = findNodes(fn, (n) => n.type === "assignment" && n.childForFieldName("left")?.text === node.text && n.childForFieldName("right")?.type === "dictionary").pop();
    return assignment?.childForFieldName("right") ?? undefined;
  };
  for (const argument of positional) {
    const dictionary = dictionaryOf(argument);
    for (const pair of dictionary?.namedChildren ?? []) {
      const key = pair.childForFieldName("key");
      const value = pair.childForFieldName("value");
      if (pair.type === "pair" && key?.type === "string" && value) out.push({ key: key.text.replace(/^[rbfuRBFU]*["']|["']$/g, ""), value });
    }
  }
  return out;
}

/**
 * Django: what `urls.py` says a view's URL parameters can hold. `<int:pk>` / `<slug:s>` / `(?P<id>\d+)` carry nothing of the caller's text,
 * `<name>` / `<str:name>` is one segment (no "/"), `<path:p>` is any text. A view no route names keeps the default (any text).
 */
function withDjangoConverters(origins: Origin[], fn: SyntaxNode, context: ProjectContext): Origin[] {
  if (!origins.some((o) => o.why === "URL parameter")) return origins;
  const routes = djangoUrlParams(context);
  let view = fn.childForFieldName("name")?.text ?? "";
  // a class-based view: the routes name the class (`PostDetail.as_view()`)
  const klass = fn.parent?.type === "block" && fn.parent.parent?.type === "class_definition" ? fn.parent.parent : fn.parent?.parent?.type === "block" && fn.parent.parent.parent?.type === "class_definition" ? fn.parent.parent.parent : undefined;
  if (klass) view = klass.childForFieldName("name")?.text ?? view;
  const params = routes.get(view);
  if (!params) return origins;
  const out: Origin[] = [];
  for (const origin of origins) {
    const kind = origin.why === "URL parameter" ? params.get(origin.name) : undefined;
    if (kind === "safe") continue;
    out.push(kind === "segment" ? { ...origin, segment: true } : origin);
  }
  return out;
}

export class PythonAnalyzer implements Analyzer {
  readonly languages: readonly SupportedLanguage[] = ["python"];

  analyze(parsed: ParsedFile, filePath: string, context?: ProjectContext): Finding[] {
    const root = parsed.tree.rootNode;
    const text = parsed.sourceCode;
    const findings: Finding[] = [];
    const seen = new Set<string>();
    const add = (finding: Finding): void => {
      const key = `${finding.ruleId}:${finding.location.startLine}:${finding.location.startColumn}`;
      if (seen.has(key)) return;
      seen.add(key);
      findings.push(finding);
    };

    const functions = findNodes(root, (n) => n.type === "function_definition");
    // The rest of the project: a call to `get_user(name)` from another module is followed into that module (see project.ts).
    const project = PythonProject.of(context ?? ProjectContext.forSingleFile(filePath, parsed));
    project.parse(filePath, parsed);

    // 2. The data flow, function by function.
    for (const fn of functions) {
      checkBudgetNow();
      if (!isFixturePath(filePath)) for (const finding of pythonLlmFindings(fn, text, filePath)) add(finding);
      const origins = withDjangoConverters(originsOf(fn), fn, project.context);
      const originNames = new Set(origins.map((o) => o.name));
      const decorators = decoratorsOf(fn);
      const isRoute = decorators.some((d) => /^@[\w.]+\.(?:route|get|post|put|delete|patch|api_route)\s*\(/.test(d));
      // nothing of the caller's in this function (a view that renders rows read from the database is still looked at: stored XSS)
      if (origins.length === 0 && !/request\b/.test(fn.text) && !(/render|TemplateResponse/.test(fn.text) && databaseNames(fn).size > 0)) continue;
      const redirectGuarded = /url_has_allowed_host_and_scheme|is_safe_url|is_safe_redirect|safe_redirect|allowed_hosts|\.startswith\(\s*["']\/["']\s*\)/.test(fn.text);

      for (const m of massAssignments(fn)) {
        add({
          ruleId: "mass-assignment",
          severity: "medium",
          confidence: "medium",
          message:
            `The whole request body (${m.body}) is passed to ${calleeText(m.call)}(...). Whatever fields the caller adds are written too (is_admin, role, balance, price, owner_id, email_verified). ` +
            `Write only the fields you accept: a Django form or serializer with an explicit field list (cleaned_data / validated_data), a schema's .load(), or pick the keys one by one.`,
          location: toLocation(m.call, filePath),
          sourceSnippet: m.body,
          sinkSnippet: snippet(m.call, text),
        });
      }

      const segmentNames = new Set(origins.filter((o) => o.segment).map((o) => o.name));
      trackTaint(fn, originNames, {
        onCall: (call, tainted, segment) => {
          for (const spec of [...sinksOf(call, text), ...llmPromptSinks(call), ...paymentSinks(call)]) {
            if (spec.rule === "open-redirect" && redirectGuarded) continue;
            // a file name that is one URL segment has no "/" in it
            const seen = spec.rule === "path-traversal" ? withSlashes(tainted, segment) : tainted;
            for (const arg of spec.args) {
              const via = carriedBy(arg, seen === tainted || DECODES.test(arg.text) ? tainted : seen);
              if (via === undefined) continue;
              add({
                ruleId: spec.rule,
                severity: spec.severity,
                confidence: spec.confidence,
                message: spec.message(via),
                location: toLocation(call, filePath),
                sourceSnippet: via,
                sinkSnippet: snippet(call, text),
              });
              break;
            }
          }
          // A value handed to a template that prints it without escaping (`{{ name|safe }}`).
          if (TEMPLATE_CALL.test(calleeText(call))) {
            const templateName = callArguments(call).positional.find((a) => a.type === "string" && /\.(?:html?|jinja2?|j2|txt|xml)["']$/i.test(a.text));
            const file = templateName ? findTemplate(project.context.root, templateName.text.replace(/^[rbfuRBFU]*["']|["']$/g, ""), "jinja") : undefined;
            if (file) {
              const stored = databaseNames(fn);
              for (const { key, value } of templateContext(call, fn)) {
                const via = carriedBy(value, tainted);
                const use = jinjaUnsafeUse(file, key, project.context.root);
                const fromDatabase = via === undefined && use ? databaseSource(value, stored) : undefined;
                if (fromDatabase !== undefined && use) {
                  add({
                    ruleId: "xss",
                    severity: "high",
                    confidence: "low",
                    message:
                      `\`${fromDatabase === "the database" ? key : fromDatabase}\` was read from the database and is handed to the template as \`${key}\`, and ${project.context.displayPath(use.file)}:${use.line} prints it without escaping (${use.how}). ` +
                      "If any visitor can store text there (a comment, a name, a profile field) this is stored XSS: a value with <script> runs in the browser of everyone who opens the page. Remove |safe (the template then escapes it), or sanitise rich text (bleach.clean) before saving it.",
                    location: toLocation(call, filePath),
                    sourceSnippet: `${fromDatabase} (database)`,
                    sinkSnippet: snippet(call, text),
                  });
                  continue;
                }
                if (via === undefined || !use) continue;
                add({
                  ruleId: "xss",
                  severity: "high",
                  confidence: "medium",
                  message:
                    `User-controlled input ('${via}') is handed to the template as \`${key}\`, and ${project.context.displayPath(use.file)}:${use.line} prints it without escaping (${use.how}). ` +
                    `A value with <script> runs in your visitors' browsers. Remove |safe (the template then escapes it), or escape the value yourself and mark only the result safe.`,
                  location: toLocation(call, filePath),
                  sourceSnippet: via,
                  sinkSnippet: snippet(call, text),
                });
              }
            }
          }
          const helper = project.resolve(call, filePath, fn, tainted);
          if (helper) {
            for (const [index, hit] of project.summary(helper)) {
              const arg = argumentFor(call, helper.fn, index);
              const via = arg ? carriedBy(arg, hit.spec.rule === "path-traversal" ? withSlashes(tainted, segment) : tainted) : undefined;
              if (via === undefined) continue;
              const place = hit.file === filePath ? `line ${hit.line}` : `${project.context.displayPath(hit.file)}:${hit.line}`;
              const route = hit.chain.length > 0 ? ` (via ${hit.chain.join(" -> ")})` : "";
              add({
                ruleId: hit.spec.rule,
                severity: hit.spec.severity,
                confidence: hit.spec.confidence,
                message: `${hit.spec.message(via)} The value is passed to ${helper.name}() and reaches the vulnerable call at ${place}${route}.`,
                location: toLocation(call, filePath),
                sourceSnippet: via,
                sinkSnippet: snippet(call, text),
              });
            }
          }
        },
        onReturn: (statement, tainted) => {
          if (!isRoute) return;
          const value = statement.namedChild(0);
          if (!value || !HTML_IN_STRING.test(value.text)) return;
          const via = carriedBy(value, tainted);
          if (via === undefined) return;
          add({
            ruleId: "xss",
            severity: "high",
            confidence: "medium",
            message: XSS_RETURN_MESSAGE(via),
            location: toLocation(statement, filePath),
            sourceSnippet: via,
            sinkSnippet: snippet(statement, text),
          });
        },
      }, segmentNames);
    }

    // Weak crypto, login cookies without HttpOnly, certificate checks switched off (patterns, no data flow).
    for (const finding of exposureFindings(root, text, filePath)) add(finding);
    for (const finding of hardeningFindings(root, text, filePath, DEVELOPMENT_FILE.test(filePath.split(/[/\\]/).slice(-3).join("/")))) add(finding);

    // 3. Checks that need no data flow.
    for (const call of findNodes(root, (n) => n.type === "call")) {
      const name = calleeText(call);
      const { keywords, positional } = callArguments(call);
      if (/(?:^|\.)run$/.test(name) && keywords.get("debug")?.text === "True") {
        add({
          ruleId: "debug-mode",
          severity: "high",
          confidence: "high",
          message:
            "The development server runs with debug=True. Flask's debugger lets anyone who can reach the server run Python code from the error page (Werkzeug console), and errors show your source and settings. " +
            "Turn it on only locally, from an environment variable (debug=os.environ.get(\"FLASK_DEBUG\") == \"1\"), and serve production with gunicorn / uvicorn.",
          location: toLocation(call, filePath),
          sourceSnippet: "debug=True",
          sinkSnippet: snippet(call, text),
        });
      }
      if (/^(?:jwt|pyjwt|jose\.jwt|jwt\.api_jwt)\.decode$/.test(name) || name === "decode_jwt") {
        const options = keywords.get("options")?.text ?? "";
        const algorithms = keywords.get("algorithms")?.text ?? positional[2]?.text ?? "";
        if (/verify_signature["']?\s*:\s*False/.test(options) || keywords.get("verify")?.text === "False" || /["']none["']/i.test(algorithms)) {
          add({
            ruleId: "insecure-jwt",
            severity: "critical",
            confidence: "high",
            message: "The JWT is decoded without checking its signature (verify=False / verify_signature: False / the \"none\" algorithm). Anyone can forge a token with any user id or role. Decode with the secret and an explicit algorithms=[\"HS256\"] list.",
            location: toLocation(call, filePath),
            sourceSnippet: "unsigned tokens accepted",
            sinkSnippet: snippet(call, text),
          });
        }
      }
    }
    for (const fn of functions) {
      if (decoratorsOf(fn).some((d) => /^@(?:\w+\.)*csrf_exempt\b/.test(d))) {
        add({
          ruleId: "csrf",
          severity: "medium",
          confidence: "medium",
          message:
            `\`${fn.childForFieldName("name")?.text ?? "this view"}\` is marked @csrf_exempt: Django's CSRF protection is switched off for it. If it changes data for a signed-in browser session, another site can make the browser send the request. ` +
            `Remove the decorator and send the CSRF token (or use token authentication, which a browser does not attach by itself).`,
          location: toLocation(fn, filePath),
          sourceSnippet: "@csrf_exempt",
          sinkSnippet: snippet(fn.parent?.type === "decorated_definition" ? (fn.parent.namedChildren.find((c) => c.type === "decorator") ?? fn) : fn, text),
        });
      }
    }
    // `settings/dev.py`, `local_settings.py`, `tests/settings.py`: debug mode is what those files are for (judged by the file's own name and
    // the two folders above it: a project that lives in a folder called `test` is not a test settings file)
    const developmentFile = DEVELOPMENT_FILE.test(filePath.split(/[/\\]/).slice(-3).join("/"));
    for (const assignment of findNodes(root, (n) => n.type === "assignment")) {
      const left = assignment.childForFieldName("left");
      const right = assignment.childForFieldName("right");
      if (!developmentFile && left?.type === "identifier" && /^DEBUG$/.test(left.text) && right?.text === "True" && !/os\.environ|getenv|env\(/.test(assignment.text)) {
        add({
          ruleId: "debug-mode",
          severity: "high",
          confidence: "medium",
          message: "DEBUG = True: Django shows detailed error pages with your settings, source and SQL to anyone, and keeps every query in memory. Read it from the environment (DEBUG = os.environ.get(\"DEBUG\") == \"1\") so production runs with False.",
          location: toLocation(assignment, filePath),
          sourceSnippet: "DEBUG = True",
          sinkSnippet: snippet(assignment, text),
        });
      }
    }

    // 4. Secrets written in the code. (Seed data, fixtures and mocks hold made-up credentials on purpose: judged by name they are noise.)
    const fixtureLike = isFixturePath(filePath);
    const lines = text.split("\n");
    for (const match of findKnownSecrets(text)) {
      if (fixtureLike && /private key/i.test(match.secret.label)) continue;
      const before = text.slice(0, match.index);
      const line = before.split("\n").length;
      const column = match.index - before.lastIndexOf("\n");
      add({
        ruleId: "hardcoded-secret",
        severity: match.secret.severity,
        confidence: "high",
        message: `A ${match.secret.label} is written into the source code (${redact(match.text)}). Anyone who can read this repository can use it. ${ROTATE}`,
        location: { file: filePath, startLine: line, startColumn: column, endLine: line, endColumn: column + match.text.length },
        sourceSnippet: redact(match.text),
        sinkSnippet: (lines[line - 1] ?? "").split(match.text).join("<redacted>").trim().slice(0, 160),
      });
    }
    for (const literal of findNodes(root, (n) => n.type === "string")) {
      const value = strippedString(literal);
      const rawName = value === undefined ? undefined : assignedName(literal);
      if (value === undefined || !rawName || value.length < 4) continue;
      const name = normalizeName(rawName);
      if (isPlaceholder(value) || fixtureLike) continue;
      const signing = isSigningSecretName(name);
      if (!signing && (!(isSensitiveName(name) && looksLikeSecret(value, name)) || isDemoLogin(text, literal.startIndex))) continue;
      if (signing && !looksLikeSecret(value, name) && !/^django-insecure-/.test(value) && value.length < 8) continue;
      add({
        ruleId: "hardcoded-secret",
        severity: "high",
        confidence: signing ? "high" : "medium",
        message: signing
          ? `\`${rawName}\` is a string written in the code (${redact(value)}) and is used to sign sessions or tokens. Anyone who reads the code can forge logins. Use a long random value from an environment variable (os.environ["${name.toUpperCase()}"]).`
          : `\`${rawName}\` is assigned a string that looks like a real credential (${redact(value)}). ${ROTATE}`,
        location: toLocation(literal, filePath),
        sourceSnippet: redact(value),
        sinkSnippet: (lines[literal.startPosition.row] ?? "").split(value).join("<redacted>").trim().slice(0, 160),
      });
    }
    if (!fixtureLike) for (const finding of envFallbackFindings(text, filePath, "python", findings)) add(finding);
    return findings;
  }
}
