/**
 * Invisible characters that text can hide instructions in: zero-width
 * characters, bidirectional overrides (Trojan Source) and the Unicode tag
 * block. Several scripts and emoji need some of them for normal spelling.
 */
const HIDDEN = /[\u200B-\u200D\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/g;
const HIDDEN_CHARACTER = /^(?:[\u200B-\u200D\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}])$/u;

/** Vowel killers. A joiner after one decides whether the next letter forms a conjunct. */
const VIRAMA = /^[\u094D\u09CD\u0A4D\u0ACD\u0B4D\u0BCD\u0C4D\u0CCD\u0D4D\u0DCA\u1039\u103A\u17D2]$/;
/** Scripts that put no spaces between words, where U+200B marks a place to break the line. */
const UNSPACED = /^[\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}\p{Script=Tibetan}]$/u;
const EMOJI = /\p{Extended_Pictographic}/u;
const EMOJI_PATTERN = /\\p\{(?:Extended_Pictographic|Emoji\w*|RGI_Emoji\w*)\}/;
const PATTERN_PUNCTUATION = /^[\\[\](){}|?:*+^$/"'`,-]$/;

const ZWSP = "\u200B";
const ZWNJ = "\u200C";
const ZWJ = "\u200D";
/** More of these in one pattern than anyone needs to strip them. */
const MAX_IN_PATTERN = 24;

const TRANSLATIONS = /(?:^|\/)(?:i18n|l10n|locales?|langs?|translations?)\/(?:.*\/)?[^/]+\.(?:json5?|[cm]?[jt]sx?|ya?ml)$/i;
/** Machine translation leaves a stray U+200B or two behind. This few cannot spell anything. */
const MAX_STRAYS = 3;

/** Whether a file is a table of translations with no more than a few stray zero-width spaces in it. */
export function hasOnlyStrays(content: string, relativePath: string): boolean {
  return TRANSLATIONS.test(relativePath) && (content.match(/\u200B+/g) ?? []).length <= MAX_STRAYS;
}

/** Next to a space, punctuation or a letter of an unspaced script; inside a Latin word or number it splits that word. */
function isStray(line: string, index: number): boolean {
  let start = index;
  let end = index;
  while (line[start - 1] === ZWSP) start--;
  while (line[end] === ZWSP) end++;
  if (end - start > 2 || line[index] !== ZWSP) return false;
  const [before, after] = [lastCharacter(line.slice(Math.max(0, start - 2), start)), firstCharacter(line.slice(end, end + 2))];
  if (HIDDEN_CHARACTER.test(before) || HIDDEN_CHARACTER.test(after)) return false;
  return !(/[\p{L}\p{N}_]/u.test(before) && /[\p{L}\p{N}_]/u.test(after)) || (CJK.test(before) && CJK.test(after));
}
const CJK = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u;

/** Where a line first holds an invisible character that its spelling does not call for. */
export function findHiddenCharacter(line: string, relativePath: string, allowStrays = false): { index: number; codePoint: number } | undefined {
  const matches = [...line.matchAll(HIDDEN)];
  if (matches.length === 0) return undefined;
  for (const { index } of matches) {
    if (isSpelling(line, index, relativePath) || isInPattern(line, index, matches.length) || (allowStrays && isStray(line, index))) continue;
    return { index, codePoint: line.codePointAt(index)! };
  }
  return undefined;
}

export function markHiddenCharacter(line: string, index: number, mark: string): string {
  return line.slice(0, index) + mark + line.slice(index + String.fromCodePoint(line.codePointAt(index)!).length);
}

function isSpelling(line: string, index: number, relativePath: string): boolean {
  const char = String.fromCodePoint(line.codePointAt(index)!);
  // Subdivision flags such as Scotland's are a black flag and a few tag characters.
  if (char > "\u{DFFFF}" || char.length === 2) return /\u{1F3F4}[\u{E0020}-\u{E007E}]{0,6}$/u.test(line.slice(Math.max(0, index - 14), index));
  const before = lastCharacter(line.slice(Math.max(0, index - 2), index));
  const after = firstCharacter(line.slice(index + 1, index + 3));
  // Spelling never needs two in a row; hidden text is made of runs.
  if (HIDDEN_CHARACTER.test(before) || HIDDEN_CHARACTER.test(after)) return false;
  if (char === ZWSP) return UNSPACED.test(before) && UNSPACED.test(after);
  if (char !== ZWJ && char !== ZWNJ) return false;
  if (VIRAMA.test(before)) return true;
  if (char === ZWJ) return EMOJI.test(line.slice(Math.max(0, index - 2), index + 3));
  return /(?:^|\/)(?:i18n|locales?)\//i.test(relativePath) || /[\u0600-\u06FF]/.test(line);
}

/** Written into a pattern that finds, strips or inserts such characters, in plain view. */
function isInPattern(line: string, index: number, count: number): boolean {
  if (count > MAX_IN_PATTERN || line.charCodeAt(index) === 0xdb40) return false;
  const trimmed = line.trim();
  if (/^\/(?![/*]).*\/[a-z]*[,;]?$/.test(trimmed)) return true;
  if (/\.replace(?:All)?\s*\([^)]*$/.test(line.slice(Math.max(0, index - 200), index))) return true;
  return EMOJI_PATTERN.test(line) && PATTERN_PUNCTUATION.test(line[index - 1] ?? "") && PATTERN_PUNCTUATION.test(line[index + 1] ?? "");
}

function lastCharacter(text: string): string {
  return [...text].pop() ?? "";
}

function firstCharacter(text: string): string {
  return [...text][0] ?? "";
}
