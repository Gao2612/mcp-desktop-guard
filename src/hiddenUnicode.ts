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
/** Scripts whose letters change shape next to each other, so that joiners between them are part of the spelling. */
const JOINING = [
  "Arabic", "Syriac", "Mongolian", "Nko", "Devanagari", "Bengali", "Gurmukhi", "Gujarati", "Oriya", "Tamil",
  "Telugu", "Kannada", "Malayalam", "Sinhala", "Myanmar", "Khmer"
].map((script) => new RegExp(`^(?=[\\p{L}\\p{M}])\\p{Script_Extensions=${script}}$`, "u"));
const ARABIC = /[\u0600-\u06FF]/;
const LATIN_OR_DIGIT = /^[\p{Script=Latin}0-9_]$/u;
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

const ISOLATED = /[\u2066-\u2068]([^\u200B\u202A-\u202E\u2066-\u2069]{1,200})\u2069/g;
const LETTER_OR_DIGIT = /^[\p{L}\p{M}\p{N}_]$/u;
const RIGHT_TO_LEFT = /[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Adlam}]/u;
/** What ends a string or starts and ends a comment. A URL is neither. */
const DELIMITER = /["`\\]|(?<![\p{L}\p{M}])'|'(?![\p{L}\p{M}])|(?<!:)\/\/|\/\*|\*\//u;

/**
 * Where a translation wraps a value in an isolate (U+2066 to U+2068, closed by
 * U+2069), as `{{name}}` in a Hebrew sentence. Such a pair shows its text in
 * place and in one piece. An open or nested one, or one that splits a word or
 * reaches past a string, does not count.
 */
function isolatedValues(line: string, relativePath: string): Set<number> {
  const known = new Set<number>();
  if (!TRANSLATIONS.test(relativePath)) return known;
  for (const { index, 0: whole, 1: text } of line.matchAll(ISOLATED)) {
    const end = index + whole.length;
    const before = lastCharacter(line.slice(Math.max(0, index - 2), index));
    const after = firstCharacter(line.slice(end, end + 2));
    if (!/[\p{L}\p{N}]/u.test(text) || DELIMITER.test(text) || HIDDEN_CHARACTER.test(before) || HIDDEN_CHARACTER.test(after)) continue;
    if (isOneWord(before, firstCharacter(text)) || isOneWord(lastCharacter(text), after)) continue;
    // From right to left, Latin text and brackets would show in another order than they are written in.
    if (whole[0] === "\u2067" && (!RIGHT_TO_LEFT.test(text) || /\p{Script=Latin}/u.test(text))) continue;
    known.add(index).add(end - 1);
  }
  return known;
}

/** Two letters that belong together; a Hebrew or Arabic prefix is written straight onto a Latin name. */
function isOneWord(left: string, right: string): boolean {
  return LETTER_OR_DIGIT.test(left) && LETTER_OR_DIGIT.test(right) && RIGHT_TO_LEFT.test(left) === RIGHT_TO_LEFT.test(right);
}

/** Where a line first holds an invisible character that its spelling does not call for. */
export function findHiddenCharacter(line: string, relativePath: string, allowStrays = false): { index: number; codePoint: number } | undefined {
  const matches = [...line.matchAll(HIDDEN)];
  if (matches.length === 0) return undefined;
  const isolated = isolatedValues(line, relativePath);
  for (const { index } of matches) {
    if (isolated.has(index) || isSpelling(line, index, relativePath) || isInPattern(line, index, matches.length) || isWholeText(line, index, relativePath, matches.length) || (allowStrays && isStray(line, index))) continue;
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
  if (char === ZWSP) return UNSPACED.test(before) ? UNSPACED.test(after) || !LETTER_OR_DIGIT.test(after) : UNSPACED.test(after) && !LETTER_OR_DIGIT.test(before);
  if (char !== ZWJ && char !== ZWNJ) return false;
  if (VIRAMA.test(before)) return true;
  if (JOINING.some((script) => script.test(before) && script.test(after))) return isSparse(line, index);
  if (char === ZWJ) return EMOJI.test(line.slice(Math.max(0, index - 2), index + 3));
  if (/(?:^|\/)(?:i18n|locales?)\//i.test(relativePath)) return true;
  // Persian endings also follow Latin words, digits and brackets, but nothing Persian is inside a Latin word.
  return ARABIC.test(line) && !(LATIN_OR_DIGIT.test(before) && LATIN_OR_DIGIT.test(after));
}

/** Spelling needs a joiner here and there; one in nearly every gap of a word is a message of its own. */
function isSparse(line: string, index: number): boolean {
  const reach = 60;
  const before = /[\p{L}\p{M}\u200C\u200D]*$/u.exec(line.slice(Math.max(0, index - reach), index))![0];
  const after = /^[\p{L}\p{M}\u200C\u200D]*/u.exec(line.slice(index, index + reach))![0];
  const word = [...(before + after)];
  const joiners = word.filter((char) => char === ZWJ || char === ZWNJ).length;
  return joiners * 2 <= word.length - joiners;
}

const TEXT_QUOTE = /["'`]/;
/** A comparison with such a text looks like one with an empty text. */
const COMPARED_BEFORE = /(?:[=!]=|\bcase|\b(?:is|not)|(?<!\bfor\s+[\w\s,]{1,30})\bin(?:\s*[([{][^)\]}]*)?)\s*$/;
const COMPARED_AFTER = /^\s*(?:[=!]=|(?:is|in|not)\b)/;
const ZERO_WIDTH = /^[\u200B-\u200D]$/;

/**
 * The only character of a text in quotes, as in a table of such characters or
 * `row || "\u200B"`: there is nothing next to it that it could hide or split.
 * In Markdown quotes are just punctuation.
 */
function isWholeText(line: string, index: number, relativePath: string, count: number): boolean {
  const quote = line[index - 1] ?? "";
  if (count > MAX_IN_PATTERN || !TEXT_QUOTE.test(quote) || line[index + 1] !== quote || line[index - 2] === "\\" || /\.mdc?x?$|rules$/i.test(relativePath)) return false;
  const rest = line.slice(index + 2);
  // The others change the order in which the rest of the line is shown, so nothing but a comment may follow.
  if (!ZERO_WIDTH.test(line[index]) && !/^[\s,;:)\]}]*(?:(?:#|\/\/).*)?$/.test(rest)) return false;
  return !COMPARED_BEFORE.test(line.slice(Math.max(0, index - 41), index - 1)) && !COMPARED_AFTER.test(rest.slice(0, 40));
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
