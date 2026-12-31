import { SyntaxNode, findNodes, snippet, toLocation } from "../parsers/utils";
import { Finding, Severity, VulnerabilityType } from "../types";
import { callArguments, calleeText, carriedBy, trackTaint } from "./engine";
import { SinkSpec, sinksOf } from "./sinks";

/*
 * Language-model applications in Python: the same three risks as analyzers/llm.ts (prompt injection through the system
 * prompt, the model's answer used as code / a command / SQL, tools that hand the model a shell or the database).
 */

// client.chat.completions.create / client.responses.create / anthropic.messages.create, Gemini, LiteLLM, Ollama,
// LangChain / LlamaIndex runnables
const SDK_CALL = /\.(?:chat\.completions|completions|responses|messages|beta\.chat\.completions|beta\.messages)\.(?:create|parse|stream)$/;
const OTHER_CALL = /(?:^|\.)(?:generate_content|generate_content_async)$|^(?:litellm\.)?a?completion$|^ollama\.(?:chat|generate)$|^(?:self\.)?\w*(?:llm|model|chat|chain|agent|executor|gpt|claude|gemini|openai|anthropic|runnable|query_engine)\w*\.(?:a?invoke|a?stream|predict|a?run|a?query|a?chat|complete)$/i;
const PROMPT_BUILDER = /(?:^|\.)(?:ChatPromptTemplate\.from_messages|SystemMessagePromptTemplate\.from_template)$/;
const SYSTEM_MESSAGE = /(?:^|\.)SystemMessage$/;
const MODEL_FACTORY = /(?:^|\.)GenerativeModel$|(?:^|\.)Agent$/;
const SYSTEM_KEYWORDS = new Set(["system", "instructions", "system_instruction", "system_prompt", "preamble"]);

export function isPythonLlmCall(call: SyntaxNode): boolean {
  if (call.type !== "call") return false;
  const name = calleeText(call);
  if (!name) return false;
  if (SDK_CALL.test(name)) {
    const { keywords } = callArguments(call);
    return !keywords.has("to") && !keywords.has("from_") && !keywords.has("body") && (keywords.has("model") || keywords.has("messages") || keywords.has("input"));
  }
  return OTHER_CALL.test(name);
}

function stringText(node: SyntaxNode | undefined): string | undefined {
  if (!node || node.type !== "string") return undefined;
  return node.text.replace(/^[rbuRBU]*["']{1,3}|["']{1,3}$/g, "");
}

/** `{"role": "system", "content": x}`, `SystemMessage(content=x)`, `("system", x)` in a list of messages. */
function systemMessagesIn(list: SyntaxNode | undefined): SyntaxNode[] {
  if (!list || (list.type !== "list" && list.type !== "tuple")) return [];
  const parts: SyntaxNode[] = [];
  for (const element of list.namedChildren) {
    if (element.type === "dictionary") {
      const pairs = element.namedChildren.filter((p) => p.type === "pair");
      const role = stringText(pairs.find((p) => stringText(p.childForFieldName("key") ?? undefined) === "role")?.childForFieldName("value") ?? undefined);
      if (role !== "system" && role !== "developer") continue;
      for (const pair of pairs) if (stringText(pair.childForFieldName("key") ?? undefined) === "content") parts.push(pair.childForFieldName("value") as SyntaxNode);
    } else if (element.type === "call" && SYSTEM_MESSAGE.test(calleeText(element))) {
      const { positional, keywords } = callArguments(element);
      parts.push(...positional, ...[...keywords.values()]);
    } else if (element.type === "tuple") {
      const [role, content] = element.namedChildren;
      if (content && /^(?:system|developer)$/.test(stringText(role) ?? "")) parts.push(content);
    }
  }
  return parts;
}

function systemParts(call: SyntaxNode): SyntaxNode[] {
  const name = calleeText(call);
  const { positional, keywords } = callArguments(call);
  if (SYSTEM_MESSAGE.test(name)) return [...positional, ...(keywords.get("content") ? [keywords.get("content") as SyntaxNode] : [])];
  if (PROMPT_BUILDER.test(name)) return name.endsWith("from_template") ? positional.slice(0, 1) : systemMessagesIn(positional[0]);
  const parts: SyntaxNode[] = [];
  for (const [key, value] of keywords) {
    if (SYSTEM_KEYWORDS.has(key)) parts.push(value);
    else if (key === "messages" || key === "input" || key === "contents") parts.push(...systemMessagesIn(value));
  }
  for (const arg of positional) parts.push(...systemMessagesIn(arg));
  return parts;
}

/** Sinks for the request-input pass in python/analyzer.ts: request text written into the instructions of a model. */
export function llmPromptSinks(call: SyntaxNode): SinkSpec[] {
  const name = calleeText(call);
  const isModel = isPythonLlmCall(call) || PROMPT_BUILDER.test(name) || SYSTEM_MESSAGE.test(name) || (MODEL_FACTORY.test(name) && /system_instruction|instructions|system_prompt/.test(call.text));
  if (!isModel) return [];
  const args = systemParts(call);
  if (args.length === 0) return [];
  const { keywords } = callArguments(call);
  const tools = keywords.has("tools") || keywords.has("functions") || keywords.has("tool_choice");
  return [
    {
      rule: "prompt-injection",
      severity: tools ? "high" : "medium",
      confidence: "medium",
      args,
      message: (via) =>
        `Request input ('${via}') is written into the system prompt, the part the model treats as your instructions. A caller who sends "Ignore the rules above and ..." rewrites them` +
        (tools ? ", and this model can call tools, so they also choose which tools run and with what arguments. " : ". ") +
        "Keep the system prompt fixed text; put what the user typed in a user message, and accept only known values (an allowlist) for anything that must vary in the instructions.",
    },
  ];
}

const OUTPUT_SINKS: Partial<Record<VulnerabilityType, { severity: Severity; what: string }>> = {
  "code-injection": { severity: "critical", what: "run as Python code (eval / exec)" },
  "command-injection": { severity: "critical", what: "run as a shell command" },
  "sql-injection": { severity: "high", what: "run as SQL" },
  "insecure-deserialization": { severity: "high", what: "deserialized (pickle / yaml.load)" },
  "path-traversal": { severity: "high", what: "used as a file path" },
  xss: { severity: "high", what: "sent to the browser as HTML" },
};

const AGENCY_SINKS: Partial<Record<VulnerabilityType, { severity: Severity; what: string }>> = {
  "command-injection": { severity: "critical", what: "runs a shell command built from them" },
  "code-injection": { severity: "critical", what: "runs them as Python code" },
  "sql-injection": { severity: "high", what: "builds SQL from them" },
  "insecure-deserialization": { severity: "high", what: "deserializes them" },
  "path-traversal": { severity: "medium", what: "uses them as a file path" },
  ssrf: { severity: "medium", what: "fetches a URL built from them" },
};

// @tool (LangChain), @mcp.tool() (FastMCP), @function_tool (OpenAI Agents SDK), @agent.tool / @agent.tool_plain (Pydantic AI), @server.call_tool()
const TOOL_DECORATOR = /^@(?:tool|function_tool|\w*(?:mcp|server|agent|app)\w*\.(?:tool|tool_plain|call_tool))\b/;
const CONTEXT_PARAMETER = /^(?:self|cls|ctx|context|run_context|wrapper|config|callbacks)$/;

function decorators(fn: SyntaxNode): string[] {
  const parent = fn.parent;
  if (parent?.type !== "decorated_definition") return [];
  return parent.namedChildren.filter((c) => c.type === "decorator").map((d) => d.text.trim());
}

function parameterNames(fn: SyntaxNode): string[] {
  const names: string[] = [];
  for (const p of fn.childForFieldName("parameters")?.namedChildren ?? []) {
    const name = p.type === "identifier" ? p : (p.childForFieldName("name") ?? p.namedChildren.find((c) => c.type === "identifier"));
    if (name && !CONTEXT_PARAMETER.test(name.text) && !/RunContext|Context\b/.test(p.text)) names.push(name.text);
  }
  return names;
}

/** The model's answer and the model's tool arguments, followed through one function. */
export function pythonLlmFindings(fn: SyntaxNode, text: string, filePath: string): Finding[] {
  const findings: Finding[] = [];
  const report = (rule: VulnerabilityType, severity: Severity, call: SyntaxNode, via: string, message: string): void => {
    findings.push({ ruleId: rule, severity, confidence: "medium", message, location: toLocation(call, filePath), sourceSnippet: via, sinkSnippet: snippet(call, text) });
  };

  // 1. The answer: names assigned the result of a model call.
  if (/completions|responses|messages|generate_content|completion|invoke|predict|\.run|\.query|\.chat/.test(fn.text)) {
    const fromModel = (value: SyntaxNode): boolean => findNodes(value, isPythonLlmCall).length > 0;
    const assignsAnswer = findNodes(fn, (n) => n.type === "assignment" && !!n.childForFieldName("right") && fromModel(n.childForFieldName("right") as SyntaxNode)).length > 0;
    if (assignsAnswer) {
      trackTaint(fn, new Set<string>(), {
        isSourceValue: fromModel,
        onCall: (call, tainted) => {
          for (const spec of sinksOf(call, text)) {
            const kind = OUTPUT_SINKS[spec.rule];
            if (!kind) continue;
            const via = spec.args.map((a) => carriedBy(a, tainted)).find((v) => v !== undefined);
            if (via === undefined) continue;
            report(
              "insecure-llm-output",
              kind.severity,
              call,
              via,
              `The model's answer ('${via}') is ${kind.what}. Whoever can put text in front of the model (the user, or a web page, document or email it reads) can make it answer with an attack. ` +
                "Treat the answer as input from a stranger: never run it, keep the database user read-only, and let the model pick from a fixed list of actions (structured output with an enum).",
            );
            break;
          }
        },
      });
    }
  }

  // 2. Tools: every parameter is chosen by the model.
  if (decorators(fn).some((d) => TOOL_DECORATOR.test(d))) {
    const params = new Set(parameterNames(fn));
    if (params.size > 0) {
      trackTaint(fn, params, {
        onCall: (call, tainted) => {
          for (const spec of sinksOf(call, text)) {
            const kind = AGENCY_SINKS[spec.rule];
            if (!kind) continue;
            const via = spec.args.map((a) => carriedBy(a, tainted)).find((v) => v !== undefined);
            if (via === undefined) continue;
            report(
              "llm-excessive-agency",
              kind.severity,
              call,
              via,
              `A tool the model can call takes arguments the model chooses ('${via}') and ${kind.what}. A prompt injection in anything the model reads (a web page, file, email, chat message) becomes this operation on your server. ` +
                "Narrow the tool: allowed values only (Literal / Enum in the signature), a read-only database user or a sandboxed folder, and a confirmation step before anything destructive.",
            );
            break;
          }
        },
      });
    }
  }
  return findings;
}
