import { maskSecrets } from "./maskSecrets.js";
import type { Finding } from "./types.js";

const MAX_SNIPPET = 180;
/** Columns kept in front of a match when the start of the line does not fit. */
const LEAD_IN = 60;
/** Wider than common editor and diff views, so code after the gap is out of sight. */
const HIDING_WIDTH = 100;
const TAB_WIDTH = 4;

/** Snippets as versions before this change wrote them, so exported baselines keep matching. */
const plainSnippets = new WeakMap<Finding, string[]>();

export function earlierSnippets(finding: Finding): readonly string[] {
  return plainSnippets.get(finding) ?? [];
}

/** The finding without the keys and passwords in its code. */
export function maskFinding(finding: Finding, rawLine: string | undefined, secrets: readonly string[]): Finding {
  const snippet = maskSecrets(finding.snippet, rawLine, secrets);
  if (snippet === finding.snippet) return finding;
  const masked = { ...finding, snippet };
  plainSnippets.set(masked, [finding.snippet, ...earlierSnippets(finding)]);
  return masked;
}

/**
 * Makes a finding show the code it is about. Snippets are cut at 180
 * characters, so a statement placed after a long run of whitespace (or far
 * along a long line) used to be missing from the report altogether. The run is
 * collapsed into a visible marker, the snippet follows the match, and the
 * message says when the code was out of view.
 */
export function discloseHiddenCode(finding: Finding, rawLine: string | undefined): Finding {
  if (rawLine === undefined || finding.snippet !== rawLine.trim().slice(0, MAX_SNIPPET)) return finding;

  const line = rawLine.trimEnd();
  const matchIndex = finding.column - 1;
  let shown = "";
  let shownMatch = 0;
  let hiddenBefore = 0;
  let last = 0;
  for (const gap of line.matchAll(/\s+/g)) {
    const width = [...gap[0]].reduce((sum, char) => sum + (char === "\t" ? TAB_WIDTH : 1), 0);
    if (width < HIDING_WIDTH) continue;
    shown += line.slice(last, gap.index);
    last = gap.index + gap[0].length;
    shown += `${shown ? " " : ""}[… ${gap[0].length} whitespace characters …] `;
    if (last <= matchIndex) {
      hiddenBefore += gap[0].length;
      shownMatch = shown.length - last;
    }
  }
  shownMatch += matchIndex;
  shown += line.slice(last);
  const indent = shown.length - shown.trimStart().length;
  shown = shown.slice(indent);
  shownMatch -= indent;

  if (shown.length > MAX_SNIPPET) {
    const start = shownMatch + LEAD_IN > MAX_SNIPPET ? shownMatch - LEAD_IN : 0;
    shown =
      start === 0
        ? shown.slice(0, MAX_SNIPPET)
        : shown.length - start < MAX_SNIPPET
          ? `…${shown.slice(1 - MAX_SNIPPET)}`
          : `…${shown.slice(start, start + MAX_SNIPPET - 2)}…`;
  }
  if (shown === finding.snippet && hiddenBefore === 0) return finding;

  const disclosed: Finding = {
    ...finding,
    snippet: shown,
    message:
      hiddenBefore > 0
        ? `${finding.message} This code sits behind ${hiddenBefore} whitespace characters on its line, out of view in most editors and diffs.`
        : finding.message
  };
  plainSnippets.set(disclosed, [finding.snippet]);
  return disclosed;
}
