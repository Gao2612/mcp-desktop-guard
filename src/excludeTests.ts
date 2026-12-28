/**
 * Directory/file patterns `--exclude-tests` (CLI) and `excludeTests`
 * (read-only MCP server) skip: operator-run, non-production trees whose
 * deliberately unsafe harness code (eval/benchmark runners spawning fixed
 * tools, spike probes, fixtures) otherwise drowns real findings. Shared
 * by both entry points so the two lists cannot drift apart.
 */
export const EXCLUDE_TESTS_PATTERNS: readonly string[] = [
  "test",
  "tests",
  "__tests__",
  "spec",
  "fixtures",
  "__fixtures__",
  "playground",
  "scripts",
  "evals",
  "eval",
  "benchmarks",
  "benchmark",
  "spikes",
  "examples",
  "example",
  "e2e",
  "*-tests",
  "*-tester",
  "test_*.py",
  "*_test.py",
  "*.test.*",
  "*.spec.*",
  "*_test.go"
];
