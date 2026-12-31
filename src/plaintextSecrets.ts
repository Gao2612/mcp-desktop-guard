import { isObject, parseJsonObject } from "./readSource.js";

const SECRET_NAME = /API_?KEY|TOKEN|SECRET|PASSW(?:OR)?D|PRIVATE_?KEY/i;
const SECRET_HEADER = /^(?:(?:proxy-)?authorization|cookie|api-?key|x-[\w-]*(?:key|token|secret|auth)[\w-]*)$/i;
const SECRET_OPTION = /^--?(?:[\w-]*-)?(?:api-?key|access-?key|token|secret|password)$/i;

/** Addresses of a secret in a password manager or cloud store, which hold nothing themselves. */
const SECRET_REFERENCE =
  /^(?:(?:op|vault|bws|bitwarden|doppler|infisical|akv|azurekeyvault|awssm|aws-sm|awsssm|gcpsm|gcp-sm|keyring|keychain|secrets?|pass|env|file|ref\+\w+):\/\/|(?:keychain|env):\w|arn:aws[\w-]*:(?:secretsmanager|ssm):|projects\/[^/]+\/secrets\/)/i;
const PLACEHOLDER = /^(?:your|replace|insert|paste|enter)[-_ ]|^change[-_ ]?me|[-_ ]here$|(.)\1{7}/i;
const PATH = /^(?:\/|~\/|\.{1,2}\/|[A-Za-z]:[\\/])/;

export interface PlaintextSecret {
  /** Where it stands, for the message: `env.API_KEY`, `headers.Authorization` or `args --token`. */
  place: string;
  name: string;
  value: string;
}

/** Credentials written out in one MCP server's environment, headers and arguments. */
export function plaintextSecrets(server: Record<string, unknown>): PlaintextSecret[] {
  const found: PlaintextSecret[] = [];
  const add = (place: string, name: string, value: string) => found.push({ place, name, value });
  if (isObject(server.env))
    for (const [name, value] of Object.entries(server.env))
      if (typeof value === "string" && isSecretVariable(name, value) && isWrittenOut(value)) add(`env.${name}`, name, value);
  if (isObject(server.headers))
    for (const [name, value] of Object.entries(server.headers))
      if (typeof value === "string" && SECRET_HEADER.test(name) && isWrittenOut(value)) add(`headers.${name}`, name, value);
  const args = Array.isArray(server.args) ? server.args.filter((arg): arg is string => typeof arg === "string") : [];
  args.forEach((arg, i) => {
    const [, option, attached] = /^(--?[\w-]+)(?:=(.*))?$/s.exec(arg) ?? [];
    const value = attached ?? args[i + 1];
    if (option && value !== undefined && SECRET_OPTION.test(option) && !value.startsWith("--") && isWrittenOut(value))
      add(`args ${option}`, attached === undefined ? value : arg, value);
    // `--header "Authorization: Bearer ..."`, as bridges to remote servers take it.
    const [, header, sent] = /^([\w-]+)\s*:\s*(.+)$/s.exec(arg) ?? [];
    if (header && SECRET_HEADER.test(header) && isWrittenOut(sent)) add(`args ${header}`, arg, sent);
  });
  return found;
}

/** Servers in the client layouts: `mcpServers` (Claude, Cursor), `servers` (VS Code) and `mcp.servers` (VS Code settings). */
export function mcpServers(parsed: Record<string, unknown>): Array<[string, Record<string, unknown>]> {
  const nested = isObject(parsed.mcp) ? parsed.mcp.servers : undefined;
  const servers = [parsed.mcpServers, parsed.servers, nested].find(isObject) ?? {};
  return Object.entries(servers).filter((entry): entry is [string, Record<string, unknown>] => isObject(entry[1]));
}

/** Every credential written out in a manifest, for keeping them out of reports. */
export function secretsInManifest(content: string): string[] {
  const parsed = parseJsonObject(content);
  const values = parsed ? mcpServers(parsed).flatMap(([, server]) => plaintextSecrets(server).map(({ value }) => value)) : [];
  // As they are and as JSON writes them, the longest first.
  return [...new Set(values.flatMap((value) => [value, JSON.stringify(value).slice(1, -1)]))].sort((a, b) => b.length - a.length);
}

function isSecretVariable(name: string, value: string): boolean {
  if (!SECRET_NAME.test(name) || /TOKENI[SZ]/i.test(name)) return false;
  // `API_KEY_FILE=/run/secrets/key` and `TOKEN_URL=https://...` say where, not what.
  if (/[-_](?:FILE|PATH|DIR)$/i.test(name) && PATH.test(value)) return false;
  if (/[-_](?:URL|URI|ENDPOINT)$/i.test(name) && /^https?:\/\/[^@\s?#]+$/i.test(value)) return false;
  return true;
}

/** Whether a value holds a secret itself, once references and placeholders are taken out of it. */
function isWrittenOut(value: string): boolean {
  const literal = value
    .trim()
    .replace(/^(?:bearer|basic|token)\s+/i, "")
    // The default in `${NAME:-default}` is written out.
    .replace(/\$\{\w+:-([^{}]*)\}/g, "$1")
    .replace(/\$\{[^{}]*\}|\{\{[^{}]*\}\}|\$\([^()]*\)|<[^<>]*>|^\$[A-Za-z_]\w*$|^%\w+%$/g, "")
    .trim();
  return literal.length >= 12 && !SECRET_REFERENCE.test(literal) && !PLACEHOLDER.test(literal);
}
