import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** Rules that report `source`, which stands far enough from its helper that only the helper's body can clear it. */
function reported(helper: string, opener: string): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-external-"));
  try {
    const source = `import { shell } from "electron";\n${helper}\n${"\n".repeat(8)}${opener}\n`;
    fs.writeFileSync(path.join(dir, "main.ts"), source, "utf8");
    return [...new Set(scanDirectory({ targetDir: dir, ruleIds: ["EL-004", "EL-006"] }).findings.map((f) => f.ruleId))].sort();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const inHandler = (body: string) =>
  `win.webContents.setWindowOpenHandler(({ url }) => {\n${body}\n  return { action: "deny" };\n});`;
const guarded = inHandler("  if (isSafeExternalUrl(url)) {\n    void shell.openExternal(url);\n  }");
const helper = (body: string, signature = "function isSafeExternalUrl(url: string): boolean") => `${signature} {\n${body}\n}`;

const REAL_CHECKS: Record<string, string> = {
  "protocol comparison": helper('const parsed = new URL(url);\nreturn parsed.protocol === "https:" || parsed.protocol === "http:";'),
  "try and catch": helper('try {\n  const { protocol } = new URL(url);\n  return ["https:", "http:"].includes(protocol);\n} catch {\n  return false;\n}'),
  "value set in try": helper('let parsed: URL;\ntry { parsed = new URL(url); } catch { return false; }\nreturn parsed.protocol === "https:";'),
  "early return": helper('const parsed = new URL(url);\nif (parsed.protocol !== "https:" && parsed.protocol !== "mailto:") return false;\nreturn true;'),
  "listed protocols": `const OPENABLE = new Set(["https:", "http:"]);\n${helper("return OPENABLE.has(new URL(url).protocol);")}`,
  "switch": helper('switch (new URL(url).protocol) {\n  case "http:":\n  case "https:":\n    return true;\n  default:\n    return false;\n}'),
  "pattern": "const isSafeExternalUrl = (url: string) => /^https?:\\/\\//i.test(url);",
  "start of the text": 'const isSafeExternalUrl = (url: string) => url.trim().startsWith("https://");',
  "stricter than the protocol": helper('const parsed = new URL(url);\nreturn parsed.protocol === "https:" && HOSTS.has(parsed.hostname);'),
  "through another helper": `const isWeb = (value: string) => new URL(value).protocol === "https:";\n${helper("if (!isWeb(url)) return false;\nreturn url.length < 2048;")}`
};

const NO_CHECKS: Record<string, string> = {
  "always true": helper("return true;"),
  "imported": 'import { isSafeExternalUrl } from "./urls";',
  "nowhere defined": "",
  "only declared": "declare function isSafeExternalUrl(url: string): boolean;",
  "looks but does not decide": helper("console.log(new URL(url).protocol);\nreturn true;"),
  "true when it cannot be read": helper('try {\n  return new URL(url).protocol === "https:";\n} catch {\n  return true;\n}'),
  "one branch lets all through": helper('if (new URL(url).protocol === "https:") return true;\nif (url.length < 100) return true;\nreturn false;'),
  "file is allowed too": helper('return ["https:", "file:"].includes(new URL(url).protocol);'),
  "list is extended": `const OPENABLE = ["https:"];\nOPENABLE.push(process.argv[2]);\n${helper("return OPENABLE.includes(new URL(url).protocol);")}`,
  "blocks a list": helper('return new URL(url).protocol !== "file:";'),
  "checks something else": helper('return new URL(location.href).protocol === "https:";'),
  "wrong way round": helper('return !(new URL(url).protocol === "https:");'),
  "switch falls through": helper('switch (new URL(url).protocol) {\n  case "file:":\n  case "https:":\n    return true;\n  default:\n    return false;\n}'),
  "pattern with a way out": "const isSafeExternalUrl = (url: string) => /^https?:|^file:/.test(url);",
  "pattern without an anchor": "const isSafeExternalUrl = (url: string) => /https?:/.test(url);",
  "start without a colon": 'const isSafeExternalUrl = (url: string) => url.startsWith("http");',
  "promise that is not awaited": helper('return new URL(url).protocol === "https:";', "async function isSafeExternalUrl(url: string): Promise<boolean>"),
  "can be replaced": "let isSafeExternalUrl = (url: string) => /^https:/.test(url);\nisSafeExternalUrl = () => true;",
  "generator": helper('yield new URL(url).protocol === "https:";', "function* isSafeExternalUrl(url: string)")
};

test("EL-004 and EL-006 accept a helper whose body limits the protocol", () => {
  for (const [name, source] of Object.entries(REAL_CHECKS)) assert.deepEqual(reported(source, guarded), [], name);
});

test("EL-004 and EL-006 report a helper that only sounds like a check", () => {
  for (const [name, source] of Object.entries(NO_CHECKS)) {
    // The comparisons in these samples are ones EL-006 finds only in the handler itself.
    assert.deepEqual(reported(source, guarded), ["EL-004", "EL-006"], name);
  }
});

test("EL-004 looks at how the answer of the helper is used", () => {
  const real = REAL_CHECKS["pattern"];
  const silent = [
    "if (!isSafeExternalUrl(url)) return;\n  void shell.openExternal(url);",
    "isSafeExternalUrl(url) && shell.openExternal(url);",
    "return isSafeExternalUrl(url) ? shell.openExternal(url) : undefined;",
    "const ok = isSafeExternalUrl(url);\n  if (!ok) throw new Error(url);\n  void shell.openExternal(url);",
    "const parsed = new URL(url);\n  if (isSafeExternalUrl(parsed.href)) setTimeout(() => shell.openExternal(parsed.toString()), 0);"
  ];
  for (const body of silent) assert.deepEqual(reported(real, `export function open(url: string) {\n  ${body}\n}`), [], body);
  const missed = [
    "isSafeExternalUrl(url);\n  void shell.openExternal(url);",
    "if (isSafeExternalUrl(url)) return;\n  void shell.openExternal(url);",
    "if (!isSafeExternalUrl(url)) console.warn(url);\n  void shell.openExternal(url);",
    "if (isSafeExternalUrl(url) || force) void shell.openExternal(url);",
    "if (isSafeExternalUrl(other)) void shell.openExternal(url);",
    "if (!isSafeExternalUrl(url)) return;\n  url = decodeURIComponent(url);\n  void shell.openExternal(url);",
    "if (isSafeExternalUrl(url)) void shell.openExternal(decodeURIComponent(url));",
    "if (isSafeExternalUrl(url)) links.forEach((url) => shell.openExternal(url));"
  ];
  for (const body of missed) assert.deepEqual(reported(real, `export function open(url: string) {\n  ${body}\n}`), ["EL-004"], body);
});

test("EL-004 follows a check written as a method", () => {
  const app = (check: string) =>
    `class Links {\n  private isAllowedUrl(url: string) {\n    return ${check};\n  }${"\n".repeat(8)}  open(url: string) {\n    if (this.isAllowedUrl(url)) void shell.openExternal(url);\n  }\n}`;
  assert.deepEqual(reported("", app('new URL(url).protocol === "https:"')), []);
  assert.deepEqual(reported("", app("url.length > 0")), ["EL-004"]);
});
