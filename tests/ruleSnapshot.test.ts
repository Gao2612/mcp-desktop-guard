import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildRuleSnapshot,
  diffRuleSnapshots,
  type RuleSnapshotEntry
} from "../src/ruleSnapshot.js";

/**
 * Rule-definition snapshot: any change to a rule's severity, scope,
 * wording, or matching logic must show up as an explicit snapshot diff
 * in the same PR. Regenerate with `npm run snapshot:rules`.
 */
const snapshotPath = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "tests",
  "rule-snapshot.json"
);

test("built-in rule definitions match the committed snapshot", () => {
  const committed = JSON.parse(
    fs.readFileSync(snapshotPath, "utf8")
  ) as RuleSnapshotEntry[];
  const current = buildRuleSnapshot();
  const diff = diffRuleSnapshots(committed, current);
  assert.deepEqual(
    diff,
    [],
    `Rule definitions changed vs tests/rule-snapshot.json:\n${diff.join("\n")}\n` +
      "If intentional, run `npm run snapshot:rules` and include the snapshot diff in the PR."
  );
});

test("snapshot diff exposes a quiet severity downgrade and logic change", () => {
  const before = buildRuleSnapshot();
  const weakened = before.map((entry) =>
    entry.id === before[0].id
      ? { ...entry, severity: "low", evaluateHash: "0".repeat(64) }
      : entry
  );
  const diff = diffRuleSnapshots(before, weakened);
  assert.equal(diff.length, 2);
  assert.ok(diff.some((line) => line.includes(`${before[0].id} severity:`)));
  assert.ok(diff.some((line) => line.includes(`${before[0].id} evaluateHash:`)));
});

test("snapshot diff reports added and removed rules", () => {
  const before = buildRuleSnapshot();
  const after = before.slice(1);
  assert.deepEqual(diffRuleSnapshots(before, after), [
    `${before[0].id}: rule removed`
  ]);
  assert.deepEqual(diffRuleSnapshots(after, before), [
    `${before[0].id}: rule added`
  ]);
});
