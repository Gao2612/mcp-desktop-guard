import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { scanDirectory } from "../src/scanner.js";

/** The lines where MCP-009 says that a redirect gets past a check. */
function linesIn(name: string, source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-redirect-"));
  try {
    fs.writeFileSync(path.join(dir, name), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-009"] }).findings.filter(({ message }) => /redirect/.test(message)).map(({ line }) => line);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** A function that checks an address and then asks for it. */
const inScript = (...lines: string[]): string => ["export async function load(url, options) {", ...lines.map((line) => `  ${line}`), "}", ""].join("\n");
const inPython = (...lines: string[]): string => ["import requests, httpx, aiohttp, urllib.request", "def load(url, **options):", ...lines.map((line) => `    ${line}`), ""].join("\n");
const CHECK = "if (await isPrivateHost(new URL(url).hostname)) throw new Error('no');";
const PY_CHECK = "if is_private_host(urlparse(url).hostname): raise ValueError()";

test("MCP-009 reports a request that follows redirects past a check for private addresses", () => {
  for (const [line, source] of [
    [3, inScript(CHECK, "return fetch(url);")],
    [3, inScript(CHECK, "return fetch(url, { headers: {}, signal });")],
    [3, inScript(CHECK, 'return fetch(url, { redirect: "follow" });')],
    [3, inScript(CHECK, "return fetch(new Request(url, { headers: {} }));")],
    [5, inScript("const target = new URL(url);", "const { address } = await resolveName(target.hostname);", "if (isPrivateIp(address)) throw new Error('no');", "return fetch(target.href);")],
    [4, inScript("const found = await resolve(new URL(url).hostname);", "if (found.some((entry) => isPrivateIp(entry.address))) return;", "return fetch(url);")],
    [4, inScript("const found = await resolve(new URL(url).hostname);", "for (const entry of found) assertPublicAddress(entry.address);", "return fetch(url);")],
    [4, inScript("const { hostname } = new URL(url);", "if (hostname === 'localhost' || hostname.startsWith('192.168.')) throw new Error('no');", "return fetch(url);")],
    [3, inScript("assertPublicUrl(options.link);", "return fetch(options.link);")],
    [5, `import axios from "axios";\nexport async function load(url) {\n  ${CHECK}\n  const settings = { timeout: 5 };\n  return axios.get(url, settings);\n}\n`],
    [4, `import axios from "axios";\nexport async function load(url, data) {\n  ${CHECK}\n  return axios.post(url, data);\n}\n`],
    [4, `import axios from "axios";\nexport async function load(url) {\n  ${CHECK}\n  return axios({ url, maxRedirects: 5 });\n}\n`],
    [4, `import got from "got";\nexport async function load(url) {\n  ${CHECK}\n  return got(url).text();\n}\n`],
    // The file says itself what the check is.
    [7, `function check(link) {\n  const host = new URL(link).hostname;\n  if (/^(?:10\\.|127\\.|169\\.254\\.)/.test(host)) throw new Error("no");\n}\nasync function load(url) {\n  check(url);\n  return fetch(url);\n}\n`],
    [5, `class Loader {\n  isSafe(link) { return !/^(?:10\\.|192\\.168\\.)/.test(new URL(link).hostname); }\n  async load(url) {\n    if (!this.isSafe(url)) throw new Error("no");\n    return fetch(url);\n  }\n}\n`],
    [5, `const BLOCKED = ["localhost", "169.254.169.254"];\nasync function load(url) {\n  const { hostname } = new URL(url);\n  if (BLOCKED.includes(hostname)) throw new Error("no");\n  return fetch(url);\n}\n`],
    [4, `const BLOCKED = [/^10\\./, /^192\\.168\\./];\nasync function load(url) {\n  if (BLOCKED.some((range) => range.test(new URL(url).hostname))) throw new Error("no");\n  return fetch(url);\n}\n`]
  ] as Array<[number, string]>)
    assert.deepEqual(linesIn("load.js", source), [line], source);
});

test("MCP-009 leaves requests alone that do not follow redirects, or whose check holds for each of them", () => {
  for (const source of [
    inScript(CHECK, 'return fetch(url, { redirect: "manual" });'),
    inScript(CHECK, 'return fetch(url, { redirect: "error", headers });'),
    inScript(CHECK, "return fetch(url, { redirect: mode });"),
    inScript(CHECK, 'return fetch(new Request(url, { redirect: "manual" }));'),
    inScript('const request = new Request(url, { redirect: "error" });', CHECK, "return fetch(request);"),
    inScript(CHECK, "return fetch(url, { dispatcher: safeAgent });"),
    inScript(CHECK, "return fetch(url, { agent });"),
    // What is in there is not known.
    inScript(CHECK, "return fetch(url, options);"),
    inScript(CHECK, "return fetch(url, { ...options, headers });"),
    inScript(CHECK, "const settings = { headers };", 'settings.redirect = "manual";', "return fetch(url, settings);"),
    inScript(CHECK, 'const settings = { redirect: "manual" };', "return fetch(url, { ...settings, headers });"),
    inScript(CHECK, "return safeFetch(url);"),
    // No check at all is for MCP-003, and a list of known hosts is another matter.
    inScript("return fetch(url);"),
    inScript("if (!allowedHosts.includes(new URL(url).hostname)) throw new Error('no');", "return fetch(url);"),
    inScript("validateUrl(url);", "return fetch(url);"),
    // Nobody but the host in the text can answer, whatever was checked.
    inScript("if (isPrivateIp(options.ip)) return;", "return fetch(`https://geo.example.com/${options.ip}`);"),
    inScript("if (isPrivateIp(options.ip)) return;", 'const service = "https://geo.example.com/";', "return fetch(service + options.ip);"),
    // The check is for something else, or comes after.
    inScript(CHECK, 'return fetch("https://api.example.com/report", { method: "POST" });'),
    inScript(CHECK, "return fetch(options.webhook);"),
    inScript("const page = await fetch(url);", CHECK, "return page;"),
    // What came back is looked at again.
    inScript(CHECK, "const page = await fetch(url);", "if (await isPrivateHost(new URL(page.url).hostname)) throw new Error('no');", "return page;"),
    inScript(CHECK, "const page = await fetch(url);", "if (page.redirected) throw new Error('no');", "return page;"),
    `import { setGlobalDispatcher } from "undici";\nsetGlobalDispatcher(safeAgent);\n${inScript(CHECK, "return fetch(url);")}`,
    `import axios from "axios";\nexport async function load(url) {\n  ${CHECK}\n  return axios.get(url, { maxRedirects: 0 });\n}\n`,
    `import axios from "axios";\nexport async function load(url, data) {\n  ${CHECK}\n  return axios.post(url, data, { maxRedirects: 0 });\n}\n`,
    `import axios from "axios";\nexport async function load(url) {\n  ${CHECK}\n  return axios.get(url, { beforeRedirect: recheck });\n}\n`,
    `import got from "got";\nexport async function load(url) {\n  ${CHECK}\n  return got(url, { followRedirect: false });\n}\n`,
    `import https from "node:https";\nexport async function load(url) {\n  ${CHECK}\n  return https.get(url);\n}\n`
  ])
    assert.deepEqual(linesIn("load.js", source), [], source);
});

test("MCP-009 reports the same in Python", () => {
  for (const [line, source] of [
    [4, inPython(PY_CHECK, "return requests.get(url, timeout=5).text")],
    [4, inPython(PY_CHECK, "return requests.get(url, allow_redirects=True).text")],
    [4, inPython(PY_CHECK, "return requests.request('GET', url).text")],
    [5, inPython(PY_CHECK, "session = requests.Session()", "return session.get(url).text")],
    [5, inPython(PY_CHECK, "with requests.Session() as session:", "    return session.get(url).text")],
    [4, inPython(PY_CHECK, "return httpx.get(url, follow_redirects=True).text")],
    [5, inPython(PY_CHECK, "with httpx.Client(follow_redirects=True) as client:", "    return client.get(url).text")],
    [4, inPython(PY_CHECK, "return urllib.request.urlopen(url).read()")],
    [7, inPython("host = urlparse(url).hostname", "for info in socket.getaddrinfo(host, None):", "    address = ipaddress.ip_address(info[4][0])", "    if address.is_private or address.is_loopback: raise ValueError()", "return requests.get(url).text")],
    [6, inPython("host = urlparse(url).hostname", "if ipaddress.ip_address(socket.gethostbyname(host)).is_private:", "    raise ValueError()", "return requests.get(url).text")],
    [5, inPython("host = urlparse(url).hostname", "if host == 'localhost' or host.startswith('192.168.'): raise ValueError()", "return requests.get(url).text")],
    [7, "import requests, ipaddress\ndef check(link):\n    if ipaddress.ip_address(urlparse(link).hostname).is_private:\n        raise ValueError()\ndef load(url):\n    check(url)\n    return requests.get(url).text\n"],
    [7, 'import requests\nRANGES = ["10.0.0.0/8", "169.254.0.0/16"]\nNETWORKS = [ipaddress.ip_network(item) for item in RANGES]\ndef load(url):\n    for network in NETWORKS:\n        if resolve(urlparse(url).hostname) in network: raise ValueError()\n    return requests.get(url).text\n'],
    [5, "import aiohttp\nasync def load(url):\n    assert_public_url(url)\n    async with aiohttp.ClientSession() as session:\n        async with session.get(url) as page:\n            return await page.text()\n"]
  ] as Array<[number, string]>)
    assert.deepEqual(linesIn("load.py", source), [line], source);
  for (const source of [
    inPython(PY_CHECK, "return requests.get(url, allow_redirects=False).text"),
    inPython(PY_CHECK, "return requests.get(url, allow_redirects=follow).text"),
    inPython(PY_CHECK, "return requests.get(url, **options).text"),
    inPython(PY_CHECK, "return requests.head(url).status_code"),
    inPython(PY_CHECK, "return httpx.get(url).text"),
    inPython(PY_CHECK, "with httpx.Client(follow_redirects=True, transport=Checked()) as client:", "    return client.get(url).text"),
    inPython(PY_CHECK, "with httpx.Client(follow_redirects=True) as client:", "    return client.get(url, follow_redirects=False).text"),
    inPython(PY_CHECK, "session = requests.Session()", "session.mount('https://', CheckedAdapter())", "return session.get(url).text"),
    inPython(PY_CHECK, "session = requests.Session()", "session.max_redirects = 0", "return session.get(url).text"),
    inPython("return requests.get(url).text"),
    inPython("if urlparse(url).hostname not in ALLOWED: raise ValueError()", "return requests.get(url).text"),
    inPython(PY_CHECK, "return requests.get('https://api.example.com').text"),
    inPython(PY_CHECK, "return requests.get(options['webhook']).text"),
    inPython("if is_private_ip(options['ip']): return None", "return requests.get(f\"https://geo.example.com/{options['ip']}\").text"),
    inPython("if is_private_ip(options['ip']): return None", "return requests.get('https://geo.example.com/%s' % options['ip']).text"),
    inPython("page = requests.get(url)", PY_CHECK, "return page.text"),
    inPython(PY_CHECK, "page = requests.get(url)", "if is_private_host(urlparse(page.url).hostname): raise ValueError()", "return page.text"),
    inPython(PY_CHECK, "page = requests.get(url)", "for step in page.history: check(step)", "return page.text")
  ])
    assert.deepEqual(linesIn("load.py", source), [], source);
});
