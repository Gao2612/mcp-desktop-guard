import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/**
 * Audit-feedback from the 2026-12-29 round-16 read-only audit (desanitized
 * pattern only): a RAG pipeline loader parsed YAML through a same-file
 * `SafeLoader` subclass, which is safe, while MCP-005 had no YAML
 * deserialization coverage at all. `yaml.load`/`load_all` without a safe
 * loader and `yaml.unsafe_load` must fire; `yaml.safe_load`, an explicit
 * `SafeLoader`/`CSafeLoader`, and a same-file subclass of one must not.
 */
test("MCP-005 flags yaml.load without a safe loader only", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-r16-"));
  try {
    fs.writeFileSync(
      path.join(dir, "loader.py"),
      [
        "import yaml",
        "",
        "class YamlLoader(yaml.SafeLoader):",
        "    pass",
        "",
        "def load_all(text, stream):",
        "    safe_subclass = yaml.load(text, Loader=YamlLoader)",
        "    safe_explicit = yaml.load(text, Loader=yaml.SafeLoader)",
        "    safe_c = yaml.load(text, yaml.CSafeLoader)",
        "    safe_fn = yaml.safe_load(text)",
        "    unsafe_default = yaml.load(text)",
        "    unsafe_loader = yaml.load(text, Loader=yaml.Loader)",
        "    unsafe_all = yaml.load_all(stream)",
        "    unsafe_fn = yaml.unsafe_load(text)",
        "    return safe_subclass",
        ""
      ].join("\n"),
      "utf8"
    );
    const result = scanDirectory({ targetDir: dir, ruleIds: ["MCP-005"] });
    assert.equal(result.findings.length, 4);
    const lines = result.findings.map((f) => f.line).sort((a, b) => a - b);
    assert.deepEqual(lines, [11, 12, 13, 14]);
    const messages = result.findings.map((f) => f.message).join("\n");
    assert.match(messages, /yaml\.load\(\) without a safe loader/);
    assert.match(messages, /yaml\.unsafe_load\(\)/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
