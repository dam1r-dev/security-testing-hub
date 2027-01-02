import { ParsedFile } from "../parsers/ast-parser";
import { SyntaxNode, findNodes, snippet, toLocation } from "../parsers/utils";
import { ProjectContext } from "../taint/project";
import { Finding, Severity, VulnerabilityType } from "../types";
import { Analyzer } from "./base-analyzer";

/*
 * Checks of how an app wires its services, not of data flow:
 *  - a Supabase Storage bucket created public while its name says it holds private files;
 *  - an OAuth login without the `state` parameter (login CSRF: the victim ends up signed in to the attacker's account);
 *  - the Next.js image optimizer allowed to fetch from any host;
 *  - GraphQL mutations that change data and never look at who is calling;
 *  - Apollo Server with its CSRF protection switched off.
 */

const SENSITIVE_BUCKET =
  /invoice|receipt|document|docs\b|private|secret|passport|identity|\bids?\b|kyc|contract|medical|health|payslip|statement|tax|resume|\bcv\b|backup|export|attachment|user[-_]?files|personal/i;

function stringValue(node: SyntaxNode | null | undefined): string | undefined {
  if (!node) return undefined;
  if (node.type === "string") return node.text.slice(1, -1);
  if (node.type === "template_string" && !node.text.includes("${")) return node.text.slice(1, -1);
  return undefined;
}

function property(object: SyntaxNode | null | undefined, key: string): SyntaxNode | undefined {
  if (!object || object.type !== "object") return undefined;
  for (const child of object.namedChildren) {
    if (child.type === "pair" && child.childForFieldName("key")?.text.replace(/^["']|["']$/g, "") === key) return child.childForFieldName("value") ?? undefined;
    if (child.type === "shorthand_property_identifier" && child.text === key) return child;
  }
  return undefined;
}

// OAuth 2 strategies built on passport-oauth2, where `state` is off unless asked for (OpenID Connect strategies keep it on).
const PASSPORT_OAUTH2 = /["'](passport-(?:oauth2|google-oauth20?|github2?|facebook|discord|gitlab2|linkedin-oauth2|spotify|microsoft|twitch(?:-new)?|slack-oauth2|reddit|dropbox-oauth2))["']/;
// An authorization request URL: the provider's /authorize endpoint with a client_id and a code or token response.
const AUTHORIZE_URL = /(?:\/authorize|\/oauth2?\/(?:v\d(?:\.\d)?\/)?auth\b|\/o\/oauth2\/(?:v2\/)?auth|\/dialog\/oauth|\/login\/oauth\/authorize)\b[^"'`]*client_id=|client_id=[^"'`]*response_type=(?:code|token)/i;

const WRITE_VERB = /^(?:delete|remove|destroy|update|edit|set|change|create|add|insert|upsert|publish|unpublish|transfer|withdraw|pay|refund|grant|revoke|assign|promote|ban|archive|reset|toggle|increment|like|vote|send|invite|approve|reject|cancel|upload)/i;
// public by design
const PUBLIC_MUTATION = /^(?:sign[_-]?up|sign[_-]?in|log[_-]?in|register|create(?:User|Account)|request(?:Password|Magic)|reset(?:Password)|verify|forgot|refresh(?:Token)?|subscribe(?:Newsletter)?|contact|send(?:Contact|Feedback|Message(?:ToSupport)?))/i;
const AUTH_WORD = /\b(?:auth|user|userId|currentUser|viewer|session|me|isAuthenticated|requireAuth|requireUser|ensureAuth|authorize|permission|role|token|jwt|claims|identity|principal|getServerSession|getSession)\b/i;

export class AppSecurityAnalyzer implements Analyzer {
  analyze(parsed: ParsedFile, filePath: string, _context?: ProjectContext): Finding[] {
    const text = parsed.sourceCode;
    const findings: Finding[] = [];
    const report = (ruleId: VulnerabilityType, severity: Severity, confidence: Finding["confidence"], node: SyntaxNode, source: string, message: string): void => {
      findings.push({ ruleId, severity, confidence, message, location: toLocation(node, filePath), sourceSnippet: source, sinkSnippet: snippet(node, text) });
    };

    // 1. supabase.storage.createBucket("invoices", { public: true }) / updateBucket(...)
    if (/\.storage\s*\.\s*(?:createBucket|updateBucket)\b/.test(text)) {
      for (const call of findNodes(parsed.tree.rootNode, (n) => n.type === "call_expression")) {
        const callee = call.childForFieldName("function");
        if (callee?.type !== "member_expression" || !/^(?:createBucket|updateBucket)$/.test(callee.childForFieldName("property")?.text ?? "")) continue;
        if (!/storage/.test(callee.childForFieldName("object")?.text ?? "")) continue;
        const args = call.childForFieldName("arguments");
        const id = stringValue(args?.namedChild(0));
        const isPublic = property(args?.namedChild(1), "public")?.text === "true";
        if (id && isPublic && SENSITIVE_BUCKET.test(id)) {
          report("supabase-rls", "high", "medium", call, "public bucket",
            `Storage bucket "${id}" is made public: every file in it can be downloaded by anyone with its URL, and no policy is checked. ` +
              "The name suggests private files. Keep the bucket private (public: false), scope reads to the owner with a storage.objects policy, " +
              "and hand out short-lived links with createSignedUrl().");
        }
      }
    }

    // 2a. passport OAuth 2 strategy without state
    if (PASSPORT_OAUTH2.test(text)) {
      for (const node of findNodes(parsed.tree.rootNode, (n) => n.type === "new_expression")) {
        const ctor = node.childForFieldName("constructor")?.text ?? "";
        if (!/Strategy$/.test(ctor)) continue;
        const options = node.childForFieldName("arguments")?.namedChild(0);
        if (options?.type !== "object") continue;
        if (!property(options, "clientID") && !property(options, "clientId")) continue;
        const state = property(options, "state");
        if ((state && state.text !== "false") || property(options, "pkce") || property(options, "store")) continue;
        report("csrf", "medium", "medium", node, "OAuth login without state",
          "This OAuth strategy does not send a `state` value, so the callback accepts a login it never started (login CSRF): an attacker " +
            "sends the victim a link that signs them in to the attacker's account, and whatever the victim saves lands there. Add `state: true` " +
            "(it needs express-session) or `pkce: true, state: true` to the strategy options.");
      }
    }

    // 2b. hand-built authorization URL without state (PKCE counts too: RFC 9700 accepts it against CSRF)
    if (/client_id/.test(text) && !/\bstate\b/.test(text.replace(/useState|setState|getState|\bstate\s*:\s*\{/g, "")) && !/code_challenge/.test(text)) {
      for (const node of findNodes(parsed.tree.rootNode, (n) => n.type === "string" || n.type === "template_string")) {
        if (!AUTHORIZE_URL.test(node.text)) continue;
        report("csrf", "medium", "low", node, "OAuth login without state",
          "This OAuth authorization URL has no `state` parameter and the file never checks one, so the callback accepts a login it never " +
            "started (login CSRF). Generate a random state per login, keep it in an HttpOnly cookie, add &state=... to the URL, and reject the " +
            "callback unless the returned state matches. Or use PKCE (code_challenge).");
        break;
      }
    }

    // 3. next.config: images.remotePatterns with hostname "**", or images.domains ["*"]
    if (/next\.config\.[cm]?[jt]s$/.test(filePath) && /remotePatterns|domains/.test(text)) {
      for (const pair of findNodes(parsed.tree.rootNode, (n) => n.type === "pair" && /^["']?(?:hostname|domains)["']?$/.test(n.childForFieldName("key")?.text ?? ""))) {
        const value = pair.childForFieldName("value");
        const wildcard = value && (stringValue(value) === "**" || stringValue(value) === "*" || (value.type === "array" && value.namedChildren.some((c) => /^["'`]\*{1,2}["'`]$/.test(c.text))));
        if (!wildcard) continue;
        report("ssrf", "medium", "medium", pair, "image optimizer open to every host",
          "The Next.js image optimizer may fetch images from any host, so /_next/image works as an open proxy: anyone can make your server " +
            "download (and pay for) arbitrary URLs, and internal addresses reachable from it are one hostname away. List the exact hosts your " +
            "images come from in images.remotePatterns.");
      }
    }

    // 4. GraphQL resolver maps: Mutation: { deletePost: (parent, args, context) => ... } that never look at the caller
    if (/\bMutation\s*:/.test(text) && !/graphql-shield|\bshield\s*\(|@auth\b|authDirective|\brule\s*\(\s*\{/.test(text)) {
      for (const pair of findNodes(parsed.tree.rootNode, (n) => n.type === "pair" && n.childForFieldName("key")?.text === "Mutation")) {
        const map = pair.childForFieldName("value");
        if (map?.type !== "object") continue;
        // Only where the app has access control to forget: a sibling mutation checks the caller and this one does not. A demo API with no
        // users at all (a public counter, a todo example) is not reported.
        const unchecked: Array<{ entry: SyntaxNode; name: string }> = [];
        let anyChecked = false;
        for (const entry of map.namedChildren) {
          let name: string | undefined;
          let fn: SyntaxNode | null | undefined;
          if (entry.type === "pair") {
            name = entry.childForFieldName("key")?.text.replace(/^["']|["']$/g, "");
            fn = entry.childForFieldName("value");
          } else if (entry.type === "method_definition") {
            name = entry.childForFieldName("name")?.text;
            fn = entry;
          }
          if (!name || !fn) continue;
          if (!["arrow_function", "function_expression", "function", "method_definition"].includes(fn.type)) {
            if (AUTH_WORD.test(fn.text.split("(")[0] ?? "") || /auth|guard|protect|shield|require/i.test(fn.text.split("(")[0] ?? "")) anyChecked = true; // withAuth(...)
            continue;
          }
          const params = fn.childForFieldName("parameters")?.namedChildren ?? [];
          const body = fn.childForFieldName("body")?.text ?? "";
          const context = params[2];
          const contextUsed = context && (context.type === "object_pattern" ? AUTH_WORD.test(context.text) : new RegExp(`\\b${context.text.replace(/\W/g, "")}\\b`).test(body) && AUTH_WORD.test(body));
          if (contextUsed || AUTH_WORD.test(body.replace(/\buser(?:Id)?\s*:\s*args\b/g, ""))) {
            anyChecked = true;
            continue;
          }
          if (WRITE_VERB.test(name) && !PUBLIC_MUTATION.test(name)) unchecked.push({ entry, name });
        }
        if (!anyChecked) continue;
        for (const { entry, name } of unchecked) {
          report("broken-access-control", "medium", "low", entry, "GraphQL mutation without a caller check",
            `The GraphQL mutation "${name}" changes data but never looks at who is calling (no user or session from the context), so anyone who ` +
              "can reach the endpoint can run it, for any record. Read the signed-in user from the context, reject the call without one, and " +
              "check that the record belongs to them (or use graphql-shield / an @auth directive). Other mutations here do check the caller.");
        }
      }
    }

    // 5. new ApolloServer({ csrfPrevention: false })
    if (/csrfPrevention\s*:\s*false/.test(text)) {
      for (const pair of findNodes(parsed.tree.rootNode, (n) => n.type === "pair" && n.childForFieldName("key")?.text === "csrfPrevention" && n.childForFieldName("value")?.text === "false")) {
        report("csrf", "medium", "high", pair, "Apollo CSRF prevention off",
          "Apollo Server's CSRF prevention is switched off, so a page on another site can make a signed-in visitor's browser send GraphQL " +
            "queries and mutations with their cookies. Remove csrfPrevention: false (it is on by default since Apollo Server 4).");
      }
    }

    return findings;
  }
}
