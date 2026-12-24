// Regenerate tests/rule-snapshot.json from the built rule definitions.
// Run after an intentional rule change so the snapshot diff in the PR
// shows exactly what was strengthened or weakened.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildRuleSnapshot } from "../dist/ruleSnapshot.js";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const target = path.join(root, "tests", "rule-snapshot.json");
const snapshot = buildRuleSnapshot();
fs.writeFileSync(target, JSON.stringify(snapshot, null, 2) + "\n", "utf8");
console.log(`Wrote ${snapshot.length} rule snapshot entries to tests/rule-snapshot.json`);
