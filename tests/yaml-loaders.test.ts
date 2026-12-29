import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** Whether MCP-005 reports a `yaml.load`, by what the loader is and not by what it is called. */
function reports(source: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-yaml-"));
  try {
    fs.writeFileSync(path.join(dir, "a.py"), `${source}\n`, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-005"] }).findings.length > 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const BUILDS_OBJECTS = [
  // Named "Safe", built on the loader that is not.
  `import yaml\nclass MySafeLoader(yaml.Loader):\n    pass\nyaml.load(text, Loader=MySafeLoader)`,
  `import yaml\nclass Base(yaml.UnsafeLoader):\n    pass\nclass SafeEnough(Base):\n    pass\nyaml.load(text, Loader=SafeEnough)`,
  `import yaml\nclass Both(yaml.Loader, yaml.SafeLoader):\n    pass\nyaml.load(text, Loader=Both)`,
  `import yaml\nSafeAlias = yaml.UnsafeLoader\nyaml.load(text, Loader=SafeAlias)`,
  `import yaml\nLoader = yaml.SafeLoader if strict else yaml.Loader\nyaml.load(text, Loader=Loader)`,
  `import yaml\nLoader = yaml.SafeLoader\nif fast:\n    Loader = yaml.CLoader\nyaml.load(text, Loader=Loader)`,
  `import yaml\ndef parse(text, loader=yaml.SafeLoader):\n    return yaml.load(text, Loader=loader)\nparse(text, yaml.Loader)`,
  `import yaml\ndef parse(text, loader):\n    return yaml.load(text, Loader=loader)`,
  `import yaml\ndef parse(text, loader):\n    return yaml.load(text, Loader=loader or yaml.SafeLoader)`,
  `import yaml\ndef parse(text, loader=None):\n    return yaml.load(text, Loader=loader)`,
  `import yaml as y\ny.load(text)`,
  `from yaml import load, Loader\nload(text, Loader=Loader)`,
  `yaml = __import__("yaml")\nyaml.load(text)`,
  // The other library, told to build any object.
  `from ruamel.yaml import YAML\nyaml = YAML(typ="unsafe")\nyaml.load(text)`,
  `from ruamel.yaml import YAML\nparser = YAML(typ=["unsafe", "pytypes"])\nparser.load_all(text)`,
  `import ruamel.yaml\ndef read(text):\n    return ruamel.yaml.YAML(typ="unsafe").load(text)`,
  `from ruamel.yaml import YAML\nyaml = YAML(typ="safe")\nif legacy:\n    yaml = YAML(typ="unsafe")\nyaml.load(text)`,
  // The name is given to PyYAML after all.
  `from ruamel.yaml import YAML\nyaml = YAML(typ="safe")\nyaml = __import__("yaml")\nyaml.load(text)`,
  `from ruamel.yaml import YAML\nyaml = YAML(typ="safe")\ndef read(text):\n    import yaml\n    return yaml.load(text)`,
  `try:\n    from ruamel.yaml import YAML\n    yaml = YAML(typ="safe")\nexcept ImportError:\n    import yaml\nyaml.load(text)`,
  // Kept in a parameter, as code does that speeds up a loop.
  `import yaml\ndef parse(text, yaml=yaml):\n    return yaml.load(text)`,
  `import yaml\ndef parse(text, *, yaml=yaml):\n    return yaml.load(text, Loader=yaml.Loader)`,
  // Another function has a parser of that name.
  `import yaml\nfrom ruamel.yaml import YAML\ndef one(text):\n    yaml = YAML(typ="safe")\n    return yaml.load(text)\ndef two(text):\n    return yaml.load(text)`
];

const READS_DATA = [
  `import yaml\nyaml.load(text, Loader=yaml.BaseLoader)`,
  `import yaml\nyaml.load(text, yaml.CBaseLoader)`,
  `import yaml\nPlain = yaml.SafeLoader\nyaml.load(text, Loader=Plain)`,
  `import yaml\nLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\nyaml.load(text, Loader=Loader)`,
  `import yaml\nLoader = yaml.CSafeLoader if fast else yaml.SafeLoader\nyaml.load(text, Loader=Loader)`,
  `import yaml\ntry:\n    from yaml import CSafeLoader as Loader\nexcept ImportError:\n    from yaml import SafeLoader as Loader\nyaml.load(text, Loader=Loader)`,
  `import yaml\ndef parse(text, loader=yaml.SafeLoader):\n    return yaml.load(text, Loader=loader)\nparse(text)`,
  `import yaml\nclass Strings(yaml.BaseLoader):\n    pass\nclass Lines(Mixin, Strings):\n    pass\nyaml.load(text, Loader=Lines)`,
  `import yaml\nfrom .loaders import SafeLineLoader\nyaml.load(text, Loader=SafeLineLoader)`,
  // Another library's parser, which happens to be called yaml.
  `from ruamel.yaml import YAML\nyaml = YAML(typ="safe")\nyaml.load(text)`,
  `from ruamel.yaml import YAML\ndef read(path):\n    yaml = YAML()\n    return yaml.load(path.read_text())`,
  `from ruamel.yaml import YAML\ndef create():\n    return YAML(typ="safe")\ndef read(path):\n    yaml = create()\n    with open("a.yaml") as f:\n        return yaml.load(f)`,
  `from ruamel.yaml import YAML\nyaml = YAML(typ="safe", pure=True)\nyaml.load_all(text)`,
  `import yaml\nfrom ruamel.yaml import YAML\ndef read(text):\n    yaml = YAML(typ="rt")\n    return yaml.load(text)`,
  `import yaml\ndef parse(text, yaml=yaml):\n    return yaml.load(text, Loader=yaml.SafeLoader)`,
  `import yaml\nfrom ruamel.yaml import YAML\ndef parse(text, yaml=YAML(typ="safe")):\n    return yaml.load(text)`,
  `import torch\nmodel = Loader(typ="unsafe")\nmodel.load(text)`,
  `import yaml\nLoader = yaml.SafeLoader\nLoader = Loader or Loader\nyaml.load(text, Loader=Loader)`,
  `import yaml\nyaml.safe_load(text)`
];

test("MCP-005 reports YAML loaders that can build any object, whatever their name", () => {
  for (const source of BUILDS_OBJECTS) assert.equal(reports(source), true, source);
});

test("MCP-005 stays silent on loaders that only read data", () => {
  for (const source of READS_DATA) assert.equal(reports(source), false, source);
});
