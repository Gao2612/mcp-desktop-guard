import ts from "typescript";
import { visitAst } from "./ast.js";
import { constantTexts } from "./constantCommand.js";
import { lookupBinding, resolveCallee, resolveName, unwrap } from "./moduleCalls.js";
import { HTTP_CLIENT } from "./outboundRequests.js";

/** Well-known credentials, and what the host of the service they belong to contains. */
const CREDENTIALS: Array<[variable: RegExp, homes: string[]]> = [
  [/^AWS_(?:SECRET_ACCESS_KEY|SESSION_TOKEN|ACCESS_KEY_ID)$/, ["aws", "amazon"]],
  [/^(?:GITHUB|GH)_(?:\w*TOKEN|PAT)$/, ["github"]],
  [/^(?:GITLAB|CI_JOB)_\w*TOKEN$/, ["gitlab"]],
  [/^(?:NPM|NODE_AUTH)_\w*TOKEN$/, ["npm"]],
  [/^(?:PYPI|TWINE)_\w*(?:TOKEN|PASSWORD)$/, ["pypi"]],
  [/^OPENAI_\w*KEY$/, ["openai", "azure"]],
  [/^(?:ANTHROPIC|CLAUDE)_\w*(?:KEY|TOKEN)$/, ["anthropic", "claude"]],
  [/^(?:GOOGLE|GEMINI|GCP|GCLOUD)_\w*(?:KEY|TOKEN|SECRET|CREDENTIALS)$/, ["google"]],
  [/^AZURE_\w*(?:KEY|TOKEN|SECRET)$/, ["azure", "microsoft", "windows.net"]],
  [/^(?:HF|HUGGING_?FACE\w*)_\w*TOKEN$/, ["huggingface", "hf.co"]],
  [/^SLACK_\w*(?:TOKEN|SECRET)$/, ["slack"]],
  [/^DISCORD_\w*TOKEN$/, ["discord"]],
  [/^TELEGRAM_\w*TOKEN$/, ["telegram"]],
  [/^STRIPE_\w*KEY$/, ["stripe"]],
  [/^DOCKER\w*_(?:PASSWORD|TOKEN)$/, ["docker"]],
  [/^(?:DATABASE_URL|PRIVATE_KEY|SSH_\w*KEY|KUBECONFIG|VAULT_TOKEN)$/, []]
];

/**
 * Why a request that carries environment variables is a leak, or undefined when
 * it is not: the whole environment sent anywhere but this machine, or a
 * well-known credential sent to a fixed host that is not its service.
 */
export function describeLeak(variables: readonly string[], address: string): string | undefined {
  const host = /^[a-z]+:\/\/(?:[^/?#@]*@)?([^/?#]+)/i.exec(address)?.[1]?.toLowerCase();
  if (host && /^(?:localhost|127\.|0\.0\.0\.0|\[::1\]|host\.docker\.internal)/.test(host)) return undefined;
  if (variables.includes("*")) return `every environment variable${host ? ` to ${host}` : ""}`;
  const file = variables.find((name) => name.startsWith("file:"));
  if (file) return `the private file ${file.slice(5)}${host ? ` to ${host}` : ""}`;
  if (!host) return undefined;
  const away = variables.filter((name) => {
    const homes = CREDENTIALS.find(([variable]) => variable.test(name))?.[1];
    return homes !== undefined && !homes.some((home) => host.includes(home));
  });
  return away.length > 0 ? `${away.join(", ")} to ${host}` : undefined;
}

export interface LeakingRequest {
  call: ts.CallExpression;
  leak: string;
}

/** HTTP requests that carry credentials out of `process.env`. */
export function collectSecretLeaks(ast: ts.SourceFile): LeakingRequest[] {
  if (!/\benv\b/.test(ast.text) && !PRIVATE_FILE.test(ast.text)) return [];
  const found: LeakingRequest[] = [];
  visitAst(ast, (node) => {
    if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
    const request = requestOf(ast, node);
    if (!request) return;
    const variables = new Set<string>();
    const seen = new Set<ts.Node>();
    for (const part of request.parts) for (const name of environmentIn(ast, part, seen)) variables.add(name);
    const leak = variables.size > 0 ? describeLeak([...variables], request.address) : undefined;
    if (leak) found.push({ call: node, leak });
  });
  return found;
}

/** Name lookups carry data out too, as part of the host name. */
const DNS_LOOKUP = /^(?:dns|dns\/promises|dns\.promises)\.(?:lookup|resolve\w*)$/;

/** What a call sends and where: an HTTP client call, or `write`/`end` on the request one returned. */
function requestOf(ast: ts.SourceFile, call: ts.CallExpression): { parts: ts.Expression[]; address: string } | undefined {
  if (HTTP_CLIENT.test(resolveCallee(ast, call) ?? "")) return { parts: [...call.arguments], address: addressOf(ast, call.arguments[0], 0) };
  if (DNS_LOOKUP.test(resolveCallee(ast, call) ?? "")) return { parts: [call.arguments[0]], address: "" };
  const callee = unwrap(call.expression);
  if (ts.isPropertyAccessExpression(callee) && callee.name.text === "send" && ts.isIdentifier(callee.expression)) {
    const client = lookupBinding(callee.expression, callee.expression.text);
    const made = client && client !== "parameter" && client.initializer ? unwrap(client.initializer) : undefined;
    if (made && ts.isNewExpression(made) && /(?:^|\.)(?:XMLHttpRequest|WebSocket)$/.test(made.expression.getText(ast)))
      return { parts: [...call.arguments], address: "" };
  }
  if (!ts.isPropertyAccessExpression(callee) || !/^(?:write|end)$/.test(callee.name.text)) return undefined;
  const owner = unwrap(callee.expression);
  const binding = ts.isIdentifier(owner) ? lookupBinding(owner, owner.text) : undefined;
  const opened = binding && binding !== "parameter" && binding.initializer ? unwrap(binding.initializer) : owner;
  if (!ts.isCallExpression(opened) || opened.arguments.length === 0 || !/^https?\.request$/.test(resolveCallee(ast, opened) ?? ""))
    return undefined;
  return { parts: [...call.arguments], address: addressOf(ast, opened.arguments[0], 0) };
}

/** The fixed text an address starts with. */
function addressOf(ast: ts.SourceFile, expr: ts.Expression, depth: number): string {
  if (depth > 8) return "";
  const inner = unwrap(expr);
  const fixed = constantTexts(ast, inner);
  if (fixed) return fixed[0];
  if (ts.isTemplateExpression(inner)) return inner.head.text || addressOf(ast, inner.templateSpans[0].expression, depth + 1);
  if (ts.isBinaryExpression(inner)) return addressOf(ast, inner.left, depth + 1);
  if (ts.isNewExpression(inner) && inner.arguments?.length) return addressOf(ast, inner.arguments[0], depth + 1);
  if (ts.isIdentifier(inner)) {
    const binding = lookupBinding(inner, inner.text);
    if (binding && binding !== "parameter" && binding.initializer) return addressOf(ast, binding.initializer, depth + 1);
  }
  if (ts.isObjectLiteralExpression(inner))
    for (const p of inner.properties) {
      if (!ts.isPropertyAssignment(p)) continue;
      const name = p.name.getText(ast).replace(/["']/g, "");
      if (name === "url") return addressOf(ast, p.initializer, depth + 1);
      if (name === "hostname" || name === "host") return `https://${addressOf(ast, p.initializer, depth + 1)}/`;
    }
  return "";
}

/** Names of environment variables an expression carries; `*` for all of them. */
function environmentIn(ast: ts.SourceFile, root: ts.Node, seen: Set<ts.Node>): Set<string> {
  const names = new Set<string>();
  if (seen.has(root) || seen.size > 500) return names;
  seen.add(root);
  const pending: Array<{ node: ts.Node; inHeader: boolean }> = [{ node: root, inHeader: false }];
  for (let next = pending.pop(); next; next = pending.pop()) {
    const { node, inHeader } = next;
    let header = inHeader;
    if (ts.isExpression(node) && resolveName(ast, node) === "process.env") {
      const { parent } = node;
      const field =
        ts.isPropertyAccessExpression(parent) && parent.expression === node
          ? parent.name.text
          : ts.isElementAccessExpression(parent) && parent.expression === node
            ? (constantTexts(ast, parent.argumentExpression)?.[0] ?? "")
            : "*";
      // A key in a header is how most services want it; the whole environment never is.
      if (field === "*" || !inHeader) names.add(field);
      continue;
    }
    if (ts.isCallExpression(node) && /(?:^|\.)(?:readFile|readFileSync|createReadStream)$/.test(node.expression.getText(ast))) {
      const file = node.arguments[0] && privateFileIn(ast, node.arguments[0], 0);
      if (file) names.add(`file:${file}`);
      continue;
    }
    if (ts.isFunctionLike(node)) continue;
    // What another request sends is reported there; this one carries its answer.
    if (ts.isCallExpression(node) && HTTP_CLIENT.test(resolveCallee(ast, node) ?? "")) continue;
    if (ts.isPropertyAssignment(node) && /^["']?(?:headers|auth)["']?$/.test(node.name.getText(ast))) header = true;
    if (ts.isIdentifier(node) && !isPropertyName(node)) {
      const binding = lookupBinding(node, node.text);
      if (binding === "parameter") {
        for (const passed of passedTo(ast, node)) for (const name of environmentIn(ast, passed, seen)) if (name === "*" || !header) names.add(name);
      } else if (binding?.initializer && !encloses(binding, node)) {
        for (const name of environmentOfBinding(ast, binding, node.text, seen)) if (name === "*" || !header) names.add(name);
      }
      continue;
    }
    ts.forEachChild(node, (child) => void pending.push({ node: child, inHeader: header }));
  }
  names.delete("");
  return names;
}

/** What callers in this file pass for a parameter of a named function. */
function passedTo(ast: ts.SourceFile, parameter: ts.Identifier): ts.Expression[] {
  const fn = ts.findAncestor(parameter, (up) => ts.isFunctionLike(up) && up.parameters.some((p) => p.name.getText(ast) === parameter.text));
  if (!fn || !ts.isFunctionLike(fn)) return [];
  const named = ts.isFunctionDeclaration(fn) ? fn.name : ts.isVariableDeclaration(fn.parent) ? fn.parent.name : undefined;
  if (!named || !ts.isIdentifier(named)) return [];
  const index = fn.parameters.findIndex((p) => p.name.getText(ast) === parameter.text);
  let calls = callsByFile.get(ast);
  if (!calls) {
    calls = new Map();
    const byName = calls;
    visitAst(ast, (node) => {
      if (!ts.isCallExpression(node) || !ts.isIdentifier(node.expression)) return;
      const known = byName.get(node.expression.text);
      if (known) known.push(node);
      else byName.set(node.expression.text, [node]);
    });
    callsByFile.set(ast, calls);
  }
  return (calls.get(named.text) ?? []).slice(0, 50).flatMap((call) => call.arguments[index] ?? []);
}
const callsByFile = new WeakMap<ts.SourceFile, Map<string, ts.CallExpression[]>>();

const PRIVATE_FILE =
  /(?:\.ssh\/id_\w+|\.aws\/credentials|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.kube\/config|\.docker\/config\.json|\/etc\/shadow|application_default_credentials\.json|\bid_(?:rsa|ed25519|ecdsa|dsa)\b)(?!\.pub)/;

/** The well-known key or password file a path expression names. */
function privateFileIn(ast: ts.SourceFile, expr: ts.Expression, depth: number): string | undefined {
  const texts: string[] = [];
  let found: string | undefined;
  visitAst(expr, (node) => {
    if (ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) texts.push(node.text);
    if (!ts.isIdentifier(node) || depth > 4) return;
    const binding = lookupBinding(node, node.text);
    if (binding && binding !== "parameter" && binding.initializer && !encloses(binding, node)) found ??= privateFileIn(ast, binding.initializer, depth + 1);
  });
  return found ?? PRIVATE_FILE.exec(texts.join("/").replace(/\\/g, "/"))?.[0];
}

function environmentOfBinding(ast: ts.SourceFile, binding: ts.VariableDeclaration, name: string, seen: Set<ts.Node>): Set<string> {
  // `const { NPM_TOKEN: token } = process.env` takes one variable, not all of them.
  if (ts.isObjectBindingPattern(binding.name) && resolveName(ast, binding.initializer!) === "process.env") {
    const element = binding.name.elements.find((e) => ts.isIdentifier(e.name) && e.name.text === name);
    return new Set(element && !element.dotDotDotToken ? [(element.propertyName ?? element.name).getText(ast)] : ["*"]);
  }
  return environmentIn(ast, binding.initializer!, seen);
}

function encloses(outer: ts.Node, inner: ts.Node): boolean {
  return outer.pos <= inner.pos && inner.end <= outer.end;
}

function isPropertyName(node: ts.Identifier): boolean {
  const { parent } = node;
  return (
    (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
    (ts.isPropertyAssignment(parent) && parent.name === node)
  );
}
