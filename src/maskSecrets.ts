import { createHash } from "node:crypto";
import { isPlaceholderKey } from "./placeholderKey.js";

/** Keys of AI providers and GitHub, by their first letters. Not `task-...`, whose `sk-` belongs to a word. */
export const KEY_LITERAL =
  /(?<![A-Za-z0-9])(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Fa-f0-9]{48,}|sk-(?:proj-)?[A-Za-z0-9_-]{24,}|gsk_[A-Za-z0-9]{40,}|pplx-[A-Za-z0-9]{32,}|xai-[A-Za-z0-9]{40,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{40,})/;
const KEY_START = /^(?:sk-ant-|sk-or-v1-|sk-proj-|sk-|gsk_|pplx-|xai-|ghp_|github_pat_)/;
const MAX_WHOLE = 178;
const CUT_KEY = /(?<![A-Za-z0-9])(sk-ant-|sk-or-v1-|sk-proj-|sk-|gsk_|pplx-|xai-|ghp_|github_pat_)[A-Za-z0-9_-]{4,}(…?)$/;
/** Fewer characters of a secret at the edge of a text say nothing. */
const MIN_PART = 4;

/**
 * Takes keys out of code that goes into a report or to a language model: a
 * report is copied into logs, tickets and chats that the code never reaches.
 * What is left says which kind of key it was and tells two keys apart, so that
 * a baseline still reports a new one. A key is far too long to be found from
 * six digits of its hash. Other values that are known to be secret can be short
 * enough to guess, so nothing about those is said. `source` is the line that a
 * text was cut from.
 */
export function maskSecrets(text: string, source = "", others: readonly string[] = []): string {
  // Before anything is masked, since that changes the length. Snippets are cut at 180 characters, not always with a mark.
  const cut = { start: text.startsWith("…"), end: text.endsWith("…") || text.length >= MAX_WHOLE };
  let masked = text;
  for (const code of [source, text]) for (const [key, mask] of keysIn(code)) masked = without(masked, key, mask, cut);
  for (const value of others) masked = without(masked, value, "[masked]", cut);
  // A key that stands on another line than the source.
  return cut.end ? masked.replace(CUT_KEY, "$1[masked]$2") : masked;
}

interface Cut {
  start: boolean;
  end: boolean;
}

/** The keys of the last long line, which every finding on it asks for again. */
let last: { code: string; keys: Array<readonly [key: string, mask: string]> } | undefined;

/** The keys in a piece of code and what to show for them, the longest first. */
function keysIn(code: string): Array<readonly [key: string, mask: string]> {
  if (last?.code === code) return last.keys;
  const keys = [...new Set(Array.from(code.matchAll(new RegExp(KEY_LITERAL, "g")), ([key]) => key))]
    .filter((key) => !isPlaceholderKey(key))
    .sort((a, b) => b.length - a.length)
    .map((key) => [key, `${KEY_START.exec(key)![0]}[masked ${createHash("sha256").update(key).digest("hex").slice(0, 6)}]`] as const);
  if (code.length > 1000) last = { code, keys };
  return keys;
}

function without(text: string, secret: string, mask: string, cut: Cut): string {
  const whole = text.includes(secret) ? text.split(secret).join(mask) : text;
  const [, before, code, after] = /^(…?)([^]*?)(…?)$/.exec(whole)!;
  const longest = Math.min(secret.length - 1, code.length);
  let shown = code;
  // A text that was cut can start or end in the middle of a secret.
  if (cut.end && shown.includes(secret.slice(0, MIN_PART))) {
    for (let length = longest; length >= MIN_PART; length--) {
      if (!shown.endsWith(secret.slice(0, length))) continue;
      shown = shown.slice(0, -length) + mask;
      break;
    }
  }
  if (cut.start && shown.includes(secret.slice(-MIN_PART))) {
    for (let length = longest; length >= MIN_PART; length--) {
      if (!shown.startsWith(secret.slice(-length))) continue;
      shown = mask + shown.slice(length);
      break;
    }
  }
  return before + shown + after;
}
