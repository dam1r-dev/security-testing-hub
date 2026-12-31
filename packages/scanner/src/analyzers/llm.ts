import { ParsedFile } from "../parsers/ast-parser";
import { SyntaxNode, findNodes, isFunctionNode, snippet, toLocation } from "../parsers/utils";
import { ProjectContext } from "../taint/project";
import { analyzeFunctionBody } from "../taint/simple-taint";
import { Finding, Severity } from "../types";
import { Analyzer, AnalyzerConfig, BaseAnalyzer } from "./base-analyzer";
import { CodeInjectionAnalyzer } from "./code-injection";
import { CommandInjectionAnalyzer } from "./command-injection";
import { findNextHandlers, hasNearbyMiddlewareWithAuthHint, isNextRouteFile, isServerActionFunction } from "./nextjs-routes";
import { PathTraversalAnalyzer } from "./path-traversal";
import { dependsOnRateLimiter, sourceFacts } from "./project-info";
import { isRequestSource } from "./sources";
import { SqlInjectionAnalyzer } from "./sql-injection";
import { SsrfAnalyzer } from "./ssrf";
import { XssAnalyzer } from "./xss";

/*
 * Applications built on a language model (OWASP Top 10 for LLM Applications):
 *  - LLM01 prompt injection: request input written into the system prompt, where the model takes it as your instructions;
 *  - LLM05 improper output handling: the model's answer run as code, a shell command, SQL, or HTML;
 *  - LLM06 excessive agency: a tool the model may call runs a shell / SQL / file operation with arguments the model chose;
 *  - LLM10 unbounded consumption: an open endpoint where every call is a paid request to the model;
 *  - an API key for the model shipped to the browser (dangerouslyAllowBrowser).
 * The model follows instructions found in ANY text it reads (a web page, a PDF, an email, a review), so everything it
 * outputs and every tool call it makes must be treated like input from a stranger.
 */

// ---- What counts as a call to a model --------------------------------------------------------------------------

// OpenAI / Anthropic / Groq / DeepSeek / Together / OpenRouter SDKs: client.chat.completions.create, client.responses.create,
// anthropic.messages.create, .stream, .parse
const SDK_METHOD = /\.(?:chat\.completions|completions|responses|messages|beta\.chat\.completions|beta\.messages)\.(?:create|parse|stream)$/;
// Vercel AI SDK
const AI_SDK_FUNCTION = /^(?:generateText|streamText|generateObject|streamObject)$/;
// Google Gemini (@google/generative-ai, @google/genai), Mistral, Ollama, Cohere
const OTHER_SDK = /(?:^|\.)(?:generateContent|generateContentStream)$|\.chat\.(?:complete|stream)$|^ollama\.(?:chat|generate)$|^cohere\.(?:chat|generate)$/;
// LangChain / LlamaIndex: model.invoke(...), chain.stream(...), agent.call(...)
const LANGCHAIN_CALL = /^(?:this\.)?\w*(?:llm|model|chat|chain|agent|executor|gpt|claude|gemini|openai|anthropic|runnable)\w*\.(?:invoke|stream|call|predict|batch|complete|chat)$/i;
// Building a prompt for later: LangChain templates and message objects.
const PROMPT_BUILDER = /(?:^|\.)(?:ChatPromptTemplate\.fromMessages|SystemMessagePromptTemplate\.fromTemplate)$/;
const MODEL_ARGUMENT_KEYS = /^(?:model|messages|input|prompt|system|instructions|contents|max_tokens|maxTokens|temperature)$/;

function calleeOf(node: SyntaxNode): string {
  return node.childForFieldName("function")?.text.replace(/\s+/g, "") ?? "";
}

function argumentNodes(call: SyntaxNode): SyntaxNode[] {
  return call.childForFieldName("arguments")?.namedChildren ?? [];
}

function pairsOf(object: SyntaxNode | undefined): Array<{ key: string; value: SyntaxNode }> {
  if (!object || object.type !== "object") return [];
  const result: Array<{ key: string; value: SyntaxNode }> = [];
  for (const child of object.namedChildren) {
    if (child.type === "pair") {
      const key = child.childForFieldName("key")?.text.replace(/^["'`]|["'`]$/g, "");
      const value = child.childForFieldName("value");
      if (key && value) result.push({ key, value });
    } else if (child.type === "shorthand_property_identifier") {
      result.push({ key: child.text, value: child });
    }
  }
  return result;
}

/** A request to a language model (not Twilio's `client.messages.create({ to, body })`). */
export function isLlmCall(node: SyntaxNode): boolean {
  if (node.type !== "call_expression") return false;
  const callee = calleeOf(node);
  if (!callee) return false;
  if (AI_SDK_FUNCTION.test(callee) || OTHER_SDK.test(callee)) return true;
  if (SDK_METHOD.test(callee)) {
    const first = argumentNodes(node)[0];
    return pairsOf(first).some((p) => MODEL_ARGUMENT_KEYS.test(p.key)) && !pairsOf(first).some((p) => /^(?:to|from|body)$/.test(p.key));
  }
  return LANGCHAIN_CALL.test(callee);
}

function stringValue(node: SyntaxNode | undefined): string | undefined {
  if (!node) return undefined;
  if (node.type === "string") return node.text.slice(1, -1);
  if (node.type === "template_string" && !node.namedChildren.some((c) => c.type === "template_substitution")) return node.text.slice(1, -1);
  return undefined;
}

/** The parts of a message list that are instructions: `{ role: "system" | "developer", content }`, `new SystemMessage(x)`, `["system", x]`. */
function systemMessagesIn(list: SyntaxNode | undefined): SyntaxNode[] {
  if (!list || list.type !== "array") return [];
  const parts: SyntaxNode[] = [];
  for (const element of list.namedChildren) {
    if (element.type === "object") {
      const pairs = pairsOf(element);
      const role = stringValue(pairs.find((p) => p.key === "role")?.value);
      if (role === "system" || role === "developer") parts.push(...pairs.filter((p) => p.key === "content" || p.key === "parts").map((p) => p.value));
    } else if (element.type === "new_expression" && /(?:^|\.)SystemMessage$/.test(element.childForFieldName("constructor")?.text ?? "")) {
      parts.push(...(element.childForFieldName("arguments")?.namedChildren ?? []));
    } else if (element.type === "array") {
      const [role, content] = element.namedChildren;
      if (content && /^["'`](?:system|developer)["'`]$/.test(role?.text ?? "")) parts.push(content);
    }
  }
  return parts;
}

const SYSTEM_KEYS = /^(?:system|instructions|systemInstruction|system_instruction|systemPrompt|preamble)$/;

/** The arguments of a model call that the model reads as YOUR instructions. */
export function systemParts(call: SyntaxNode): SyntaxNode[] {
  if (call.type === "new_expression") return call.childForFieldName("arguments")?.namedChildren ?? [];
  const callee = calleeOf(call);
  const args = argumentNodes(call);
  if (PROMPT_BUILDER.test(callee)) return callee.endsWith("fromTemplate") ? args.slice(0, 1) : systemMessagesIn(args[0]);
  const parts: SyntaxNode[] = [];
  for (const arg of args) {
    if (arg.type === "array") parts.push(...systemMessagesIn(arg)); // model.invoke([new SystemMessage(...), ...])
    for (const { key, value } of pairsOf(arg)) {
      if (SYSTEM_KEYS.test(key)) parts.push(value);
      else if (key === "messages" || key === "input" || key === "contents") parts.push(...systemMessagesIn(value));
      else if (key === "config") for (const inner of pairsOf(value)) if (SYSTEM_KEYS.test(inner.key)) parts.push(inner.value); // @google/genai
    }
  }
  return parts;
}

function hasTools(call: SyntaxNode): boolean {
  return argumentNodes(call).some((arg) => pairsOf(arg).some((p) => /^(?:tools|functions|tool_choice|toolChoice)$/.test(p.key)));
}

function isPromptSink(node: SyntaxNode): boolean {
  if (node.type === "new_expression") return /(?:^|\.)SystemMessage$/.test(node.childForFieldName("constructor")?.text ?? "");
  return isLlmCall(node) || (node.type === "call_expression" && PROMPT_BUILDER.test(calleeOf(node)));
}

// ---- LLM01: request input in the system prompt -----------------------------------------------------------------

class PromptInjectionAnalyzer extends BaseAnalyzer {
  constructor(private readonly withTools: boolean) {
    super();
  }

  protected config(): AnalyzerConfig {
    const withTools = this.withTools;
    return {
      ruleId: "prompt-injection",
      severity: withTools ? "high" : "medium",
      confidence: "medium",
      isSource: isRequestSource,
      isSink: (node) => isPromptSink(node) && (node.type !== "call_expression" || hasTools(node) === withTools),
      sinkArgs: systemParts,
      messageFor: (via) =>
        `Request input ('${via}') is written into the system prompt, the part the model treats as your instructions. ` +
        `A caller who sends "Ignore the rules above and ..." rewrites them` +
        (withTools ? ", and this model can call tools, so they also decide which tools run and with what arguments. " : ": they decide what the model says in your name and what it reveals of the prompt. ") +
        "Keep the system prompt fixed text; put what the user typed in a user message, and if a value must go into the instructions, accept only known values (an allowlist of languages, tones, product ids).",
    };
  }
}

// ---- LLM05: the model's answer used as code, a command, SQL, HTML ----------------------------------------------

type AnalyzerClass = new () => BaseAnalyzer;

class ConfiguredAnalyzer extends BaseAnalyzer {
  constructor(private readonly cfg: AnalyzerConfig) {
    super();
  }

  protected config(): AnalyzerConfig {
    return this.cfg;
  }
}

function outputRule(Base: AnalyzerClass, severity: Severity, what: string, fix: string): () => BaseAnalyzer {
  return () =>
    new ConfiguredAnalyzer({
      ...exposeConfig(Base),
      ruleId: "insecure-llm-output",
      severity,
      confidence: "medium",
      isSource: isLlmCall,
      onlyOwnSources: true,
      messageFor: (via) =>
        `The model's answer ('${via}') is ${what}. Whoever can put text in front of the model (the user, or a web page, document or email it reads) can make it answer with an attack, ` +
        `so treat the answer as input from a stranger. ${fix}`,
    });
}

const OUTPUT_RULES: Array<() => BaseAnalyzer> = [
  outputRule(CodeInjectionAnalyzer, "critical", "run as code (eval / new Function / vm)", "Never run generated code in your process: if you must, run it in an isolated sandbox with no network and no secrets."),
  outputRule(CommandInjectionAnalyzer, "critical", "run as a shell command", "Let the model choose from a fixed list of commands (an enum in the tool schema) and pass arguments as an array to execFile, never through a shell."),
  outputRule(SqlInjectionAnalyzer, "high", "run as SQL", "Use a read-only database user with access to the needed tables only, and prefer letting the model fill parameters of queries you wrote."),
  outputRule(XssAnalyzer, "high", "sent to the browser as HTML", "Escape it, or render the markdown and run the HTML through a sanitizer (DOMPurify, sanitize-html) before sending it."),
  outputRule(PathTraversalAnalyzer, "high", "used as a file path", "Resolve it inside one folder and reject anything that leaves it (path.resolve + startsWith), or map the answer to known file names."),
];

// Chat interfaces that put the model's answer into the page as HTML.
const AI_UI_FILE = /\buse(?:Chat|Completion|Assistant|Object)\b|from\s+["'](?:ai\/react|@ai-sdk\/react|ai\/svelte|@ai-sdk\/vue)["']|\bopenai\b|\bcompletion\b|\bstreamText\b/i;
const MODEL_TEXT = /\b(?:message|messages|msg|m|chat|item)\??\.(?:content|text|parts)\b|\b(?:completion|answer|aiResponse|aiText|botReply|reply|generated\w*|llm\w*|gptResponse|response\.text|output)\b/i;
const SANITIZED = /DOMPurify|sanitize|xss\(|escapeHtml|he\.encode|purify/i;

function unsafeHtmlFindings(parsed: ParsedFile, filePath: string): Finding[] {
  const text = parsed.sourceCode;
  if (!AI_UI_FILE.test(text) || !/dangerouslySetInnerHTML|rehypeRaw|rehype-raw|\.innerHTML\s*=/.test(text)) return [];
  const findings: Finding[] = [];
  const root = parsed.tree.rootNode;
  for (const attr of findNodes(root, (n) => n.type === "jsx_attribute" && n.namedChild(0)?.text === "dangerouslySetInnerHTML")) {
    const value = attr.text;
    if (!MODEL_TEXT.test(value) || SANITIZED.test(value)) continue;
    findings.push({
      ruleId: "insecure-llm-output",
      severity: "high",
      confidence: "medium",
      message:
        "The model's answer is put into the page as raw HTML (dangerouslySetInnerHTML). A prompt injection (text in a web page, file or message the model read) makes it answer with " +
        '<img src=x onerror="fetch(...)"> and that runs in the user\'s browser with their session: a stored XSS written by the model. ' +
        "Render markdown with react-markdown (no rehype-raw), or sanitize the HTML with DOMPurify before inserting it.",
      location: toLocation(attr, filePath),
      sourceSnippet: snippet(attr, text),
      sinkSnippet: snippet(attr, text),
    });
  }
  for (const assignment of findNodes(root, (n) => n.type === "assignment_expression" && /\.innerHTML$/.test(n.childForFieldName("left")?.text ?? ""))) {
    const right = assignment.childForFieldName("right")?.text ?? "";
    if (!MODEL_TEXT.test(right) || SANITIZED.test(right)) continue;
    findings.push({
      ruleId: "insecure-llm-output",
      severity: "high",
      confidence: "medium",
      message: "The model's answer is assigned to innerHTML. A prompt injection makes it answer with HTML that runs script in the user's browser. Use textContent, or sanitize the HTML with DOMPurify first.",
      location: toLocation(assignment, filePath),
      sourceSnippet: snippet(assignment, text),
      sinkSnippet: snippet(assignment, text),
    });
  }
  if (/rehype-?raw/i.test(text) && !/rehype-?sanitize/i.test(text) && MODEL_TEXT.test(text)) {
    const index = text.search(/rehypeRaw|rehype-raw/);
    const line = text.slice(0, index).split("\n").length;
    findings.push({
      ruleId: "insecure-llm-output",
      severity: "medium",
      confidence: "low",
      message:
        "Markdown from the model is rendered with rehype-raw, which lets HTML in the answer through to the page. Add rehype-sanitize after it (rehypePlugins: [rehypeRaw, rehypeSanitize]) or drop rehype-raw.",
      location: { file: filePath, startLine: line, startColumn: 1, endLine: line, endColumn: 1 },
      sourceSnippet: (text.split("\n")[line - 1] ?? "").trim(),
      sinkSnippet: (text.split("\n")[line - 1] ?? "").trim(),
    });
  }
  return findings;
}

// ---- LLM06: tools that hand the model a shell, SQL or the file system ------------------------------------------

interface SinkKind {
  config: AnalyzerConfig;
  severity: Severity;
  what: string;
}

function exposeConfig(Base: AnalyzerClass): AnalyzerConfig {
  // config() is protected: read it through an instance, the one place that needs it
  return (new Base() as unknown as { config(): AnalyzerConfig }).config();
}

const HTTP_CLIENT = /^(?:fetch|axios(?:\.\w+)?|got(?:\.\w+)?|https?\.(?:get|request)|undici\.\w+|ky(?:\.\w+)?|superagent\.\w+)$/;

function httpOnly(config: AnalyzerConfig): AnalyzerConfig {
  return { ...config, isSink: (node) => config.isSink(node) && HTTP_CLIENT.test(node.childForFieldName("function")?.text ?? "") };
}

let agencySinks: SinkKind[] | undefined;
function toolSinks(): SinkKind[] {
  agencySinks ??= [
    { config: exposeConfig(CommandInjectionAnalyzer), severity: "critical", what: "runs a shell command built from them" },
    { config: exposeConfig(CodeInjectionAnalyzer), severity: "critical", what: "runs them as code" },
    { config: exposeConfig(SqlInjectionAnalyzer), severity: "high", what: "builds SQL from them" },
    { config: exposeConfig(PathTraversalAnalyzer), severity: "medium", what: "uses them as a file path" },
    // only real HTTP clients: `request(args.server, ...)` in an MCP client is a call by server name, not a fetch
    { config: httpOnly(exposeConfig(SsrfAnalyzer)), severity: "medium", what: "fetches a URL built from them" },
  ];
  return agencySinks;
}

const TOOL_FACTORY = /^(?:tool|createTool|dynamicTool|function_tool|defineTool)$/;
const MCP_REGISTER = /^(?:\w*(?:server|mcp)\w*)\.(?:tool|registerTool)$/i;
const LANGCHAIN_TOOL = /^(?:DynamicTool|DynamicStructuredTool|StructuredTool)$/;
const APPROVAL = /^(?:needsApproval|requireApproval|requiresApproval|needsConfirmation|requireConfirmation)$/;

function lastFunction(nodes: SyntaxNode[]): SyntaxNode | undefined {
  return [...nodes].reverse().find((n) => isFunctionNode(n));
}

/** The functions the model can call, with the node where each is declared. */
function toolHandlers(root: SyntaxNode): Array<{ handler: SyntaxNode; at: SyntaxNode }> {
  const found: Array<{ handler: SyntaxNode; at: SyntaxNode }> = [];
  for (const node of findNodes(root, (n) => n.type === "call_expression" || n.type === "new_expression")) {
    const args = node.type === "call_expression" ? argumentNodes(node) : (node.childForFieldName("arguments")?.namedChildren ?? []);
    if (node.type === "new_expression") {
      if (!LANGCHAIN_TOOL.test(node.childForFieldName("constructor")?.text ?? "")) continue;
      const fn = pairsOf(args[0]).find((p) => p.key === "func")?.value;
      if (fn && isFunctionNode(fn)) found.push({ handler: fn, at: node });
      continue;
    }
    const callee = calleeOf(node);
    if (TOOL_FACTORY.test(callee)) {
      const pairs = pairsOf(args[0]);
      if (pairs.some((p) => APPROVAL.test(p.key) && p.value.text !== "false")) continue;
      const fn = pairs.find((p) => /^(?:execute|handler|func|invoke|run)$/.test(p.key))?.value ?? (isFunctionNode(args[0] ?? node) ? args[0] : undefined);
      if (fn && isFunctionNode(fn)) found.push({ handler: fn, at: node });
    } else if (MCP_REGISTER.test(callee)) {
      const fn = lastFunction(args);
      if (fn) found.push({ handler: fn, at: node });
    } else if (/\.setRequestHandler$/.test(callee) && /CallToolRequestSchema/.test(args[0]?.text ?? "")) {
      const fn = lastFunction(args);
      if (fn) found.push({ handler: fn, at: node });
    }
  }
  return found;
}

function parameterNames(fn: SyntaxNode): { node: SyntaxNode; names: string[] } | undefined {
  const params = fn.childForFieldName("parameters") ?? fn.childForFieldName("parameter");
  if (!params) return undefined;
  const names: string[] = [];
  const visit = (node: SyntaxNode): void => {
    if (node.type === "type_annotation") return;
    if (node.type === "identifier" || node.type === "shorthand_property_identifier_pattern") names.push(node.text);
    else if (node.type === "pair_pattern") {
      const value = node.childForFieldName("value");
      if (value) visit(value);
      return;
    }
    for (const child of node.namedChildren) visit(child);
  };
  visit(params);
  // `(args, extra)` in an MCP handler: the second parameter is the SDK's context, not the model's
  return names.length > 0 ? { node: params, names: names.slice(0, params.type === "identifier" ? 1 : names.length) } : undefined;
}

function agencyFindings(parsed: ParsedFile, filePath: string): Finding[] {
  const text = parsed.sourceCode;
  if (!/\b(?:tool|registerTool|DynamicTool|DynamicStructuredTool|CallToolRequestSchema|createTool|function_tool)\b/.test(text)) return [];
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const { handler, at } of toolHandlers(parsed.tree.rootNode)) {
    const params = parameterNames(handler);
    const body = handler.childForFieldName("body");
    if (!params || !body) continue;
    for (const kind of toolSinks()) {
      const pairs = analyzeFunctionBody(body, () => false, kind.config.isSink, { sources: [], origins: [params], sinkArgs: kind.config.sinkArgs });
      for (const pair of pairs) {
        const key = `${pair.sink.startIndex}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          ruleId: "llm-excessive-agency",
          severity: kind.severity,
          confidence: "medium",
          message:
            `A tool the model can call takes arguments the model chooses ('${pair.taintedVia}') and ${kind.what}. The model picks those arguments from everything it has read, ` +
            "so a prompt injection in a web page, file, email or chat message becomes this operation on your server. " +
            "Narrow the tool: a fixed list of allowed values (an enum in the schema), a read-only database user or a sandboxed folder, and ask the user to confirm before anything destructive (needsApproval: true in the AI SDK).",
          location: toLocation(pair.sink, filePath),
          sourceSnippet: snippet(at, text).split("\n")[0] ?? "",
          sinkSnippet: snippet(pair.sink, text),
        });
      }
    }
  }
  return findings;
}

// ---- LLM10 and keys in the browser -----------------------------------------------------------------------------

const AUTH_CHECK =
  /\b(?:auth|getServerSession|getSession|currentUser|getUser|getAuth|requireUser|requireAuth|requireSession|validateRequest|verifyToken|verifyIdToken|getToken|withAuth|clerkClient|isAuthenticated|ensureAuth\w*)\s*\(|\bjwt\.verify\b|\bsession\??\.user\b|\buserId\b\s*(?:===|!==|==)?\s*(?:null|undefined)?|Unauthorized|status:\s*401|status\(\s*401\s*\)/;

function hasAuthCheck(text: string): boolean {
  return AUTH_CHECK.test(text);
}

function openEndpointFindings(parsed: ParsedFile, filePath: string): Finding[] {
  const text = parsed.sourceCode;
  if (!/generateText|streamText|generateObject|streamObject|completions|messages\.create|responses\.create|generateContent|invoke\(/.test(text)) return [];
  const handlers: SyntaxNode[] = [];
  if (isNextRouteFile(filePath)) handlers.push(...findNextHandlers(parsed.tree.rootNode).filter((h) => h.method !== "GET" || /searchParams/.test(h.node.text)).map((h) => h.node));
  if (/^\s*["']use server["']/m.test(text)) handlers.push(...findNodes(parsed.tree.rootNode, (n) => isFunctionNode(n) && isServerActionFunction(n)));
  if (handlers.length === 0) return [];
  if (hasAuthCheck(text) || dependsOnRateLimiter(filePath) || sourceFacts(filePath)?.rateLimit || hasNearbyMiddlewareWithAuthHint(filePath)) return [];
  const findings: Finding[] = [];
  for (const handler of handlers) {
    const call = findNodes(handler, isLlmCall)[0];
    if (!call) continue;
    findings.push({
      ruleId: "missing-rate-limit",
      severity: "medium",
      confidence: "medium",
      message:
        "Anyone on the internet can call this endpoint, and each call is a paid request to the model: a script that calls it in a loop spends your API budget (and can get the key suspended). " +
        "Require a signed-in user, limit calls per user and per IP (@upstash/ratelimit, a counter in your database), cap max tokens, and set a monthly spending limit with the provider.",
      location: toLocation(call, filePath),
      sourceSnippet: snippet(handler, text).split("\n")[0] ?? "",
      sinkSnippet: snippet(call, text),
    });
  }
  return findings;
}

function browserKeyFindings(parsed: ParsedFile, filePath: string): Finding[] {
  const text = parsed.sourceCode;
  if (!/dangerouslyAllowBrowser/.test(text)) return [];
  const findings: Finding[] = [];
  for (const pair of findNodes(parsed.tree.rootNode, (n) => n.type === "pair" && n.childForFieldName("key")?.text === "dangerouslyAllowBrowser")) {
    if (pair.childForFieldName("value")?.text !== "true") continue;
    const apiKey = pairsOf(pair.parent ?? undefined).find((p) => p.key === "apiKey")?.value;
    // bring-your-own-key apps pass the key the user typed: that is their key, in their browser
    if (apiKey && !/process\.env|import\.meta\.env|^["'`]/.test(apiKey.text)) continue;
    findings.push({
      ruleId: "sensitive-data-exposure",
      severity: "high",
      confidence: "high",
      message:
        "The model client runs in the browser (dangerouslyAllowBrowser: true), so its API key is in the JavaScript every visitor downloads: anyone can copy it from the network tab and spend your quota. " +
        "Call the model from your server (an API route or server action) and keep the key in a server-only environment variable.",
      location: toLocation(pair, filePath),
      sourceSnippet: snippet(pair, text),
      sinkSnippet: snippet(pair, text),
    });
  }
  return findings;
}

/** Every LLM-application check for JavaScript and TypeScript. */
export class LlmAnalyzer implements Analyzer {
  private readonly taint: BaseAnalyzer[] = [new PromptInjectionAnalyzer(true), new PromptInjectionAnalyzer(false), ...OUTPUT_RULES.map((make) => make())];

  analyze(parsed: ParsedFile, filePath: string, context?: ProjectContext): Finding[] {
    const text = parsed.sourceCode;
    // nothing to do in a file that never talks to a model or defines a tool
    if (!/openai|anthropic|generateText|streamText|generateObject|streamObject|generateContent|langchain|ChatPromptTemplate|SystemMessage|ollama|mistral|cohere|groq|\btool\s*\(|registerTool|CallToolRequestSchema|DynamicTool|completions|useChat|useCompletion|dangerouslyAllowBrowser|\.invoke\(/i.test(text)) return [];
    const findings: Finding[] = [];
    for (const analyzer of this.taint) findings.push(...analyzer.analyze(parsed, filePath, context));
    findings.push(...unsafeHtmlFindings(parsed, filePath), ...agencyFindings(parsed, filePath), ...openEndpointFindings(parsed, filePath), ...browserKeyFindings(parsed, filePath));
    // `model.invoke([new SystemMessage(x)])` matches both the message and the call: one finding per rule and line
    const seen = new Set<string>();
    return findings.filter((f) => {
      const key = `${f.ruleId}:${f.location.startLine}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }
}
