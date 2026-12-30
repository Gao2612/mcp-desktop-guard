/**
 * Whether a text that is nothing but one zero-width character is written down
 * as such, as in a table of these characters or `row || "\u200B"`. It looks
 * like an empty text, so it is not where it decides something: compared, looked
 * for in another text, used as a key or as a condition. What this cannot follow
 * does not count as written down.
 */

/** As far as this looks in each direction. */
const REACH = 400;
const NAME_REACH = 2000;
const CODE = /\.(?:[cm]?[jt]sx?|pyw?|json[c5]?)$/i;

const OPENERS: Record<string, string> = { ")": "(", "]": "[", "}": "{" };
const QUOTE = /["'`]/;

const COMPARISON = /[=!]==?|[<>]=|(?<![\w$.])(?:case|in|of|is|not|instanceof|typeof|switch|match)(?![\w$])|(?<![\w$)\]])!/;
/** The part of a loop before the values it goes over. */
const LOOP = /(?<![\w$.])for\s+(?:await\s+)?[\w$\s,*{}[\]()]*?\s(?:in|of)\s*$/;
const LOOP_IN_BRACKETS = /^\s*(?:const\s+|let\s+|var\s+)?[\w$\s,{}[\]]+\s(?:in|of)\s*$/;
/** Where another value starts: an assignment, an alternative, a branch. */
const VALUE_STARTS = /\|\||&&|\?\?|\?(?!\.)|:|=>|(?<![=!<>])=(?!=)|(?<![\w$.])(?:return|yield|await|or|and|else|if|lambda|elif|while)(?![\w$])/;
/** Where the value ends. Anything that asks whether the value is there is not among them. */
const VALUE_ENDS = /\|\||\?\?|:|(?<![\w$.])(?:or|if|else|for)(?![\w$])/;
/** The start of a condition that has no brackets around it, or of one in Python that goes on after them. */
const CONDITION = /^\s*(?:if|elif|while|assert)(?![\w$])(?!\s*\(\)\s*(?!or\b|and\b|not\b|\|\||&&)\S)[^:]*$/;
const CONDITION_WORDS = /^(?:if|elif|while|switch|match|not|assert|in|is|case|typeof)$/;
const PLAIN_WORDS = /^(?:of|return|yield|await|else|and|or|print|default|as)$/;
/** Collections and wrappers that still are the text, or hold it. */
const HOLDERS = /^(?:Set|Map|Array|String|set|frozenset|list|tuple|dict|str|of|from)$/;
/** Calls that write a text, or take it out of another one. */
const USES = /^(?:text|createTextNode|insertText|write|join|r?split|replace(?:All)?|[lr]?strip|trim|sub|jsxs?|createElement|h)$/;
const METHODS = /^(?:join|repeat|concat|encode|flat)$/;

interface Side {
  /** What stands next to the value, up to a comma or a semicolon: strings as "" and brackets as (), [] or {}. */
  text: string;
  /** Where the bracket around the value is, or -1 if the line starts or ends first. */
  bracket: number;
  /** Whether a semicolon comes before that. */
  statement?: boolean;
}

export function isWrittenDown(line: string, index: number, relativePath: string): boolean {
  if (!CODE.test(relativePath)) return false;
  let [from, to] = [index - 1, index + 1];
  const comment = /\.pyw?$/i.test(relativePath) ? "#" : "//";
  const [first, last] = [Math.max(-1, from - REACH), Math.min(line.length, to + REACH)];
  for (;;) {
    const left = lookLeft(line, from, first);
    if (!left) return false;
    const isHead = left.bracket > 0 && /(?<![\w$.])for(?:\s+await)?\s*$/.test(line.slice(Math.max(0, left.bracket - 20), left.bracket));
    const isLoop = isHead && LOOP_IN_BRACKETS.test(left.text);
    const right = lookRight(line, to, last, comment, left.statement || isHead);
    if (!right) return false;
    if (decides(isLoop ? "" : left.text, right.text) || isComparedLater(left.text, line, to)) return false;
    if (isLoop || (isHead && /=/.test(left.text)) || left.statement || right.statement || (left.bracket < 0 && right.bracket < 0)) return true;
    if (left.bracket >= 0) {
      const opener = line[left.bracket];
      if (right.bracket >= 0 && OPENERS[line[right.bracket]] !== opener) return false;
      const before = line.slice(Math.max(0, left.bracket - 60), left.bracket);
      const word = /(?<![\w$])[\w$]+$/.exec(before.trimEnd())?.[0];
      const isWord = word !== undefined && !CONDITION_WORDS.test(word) && !PLAIN_WORDS.test(word);
      if (opener === "(") {
        if (word === "for" || (word !== undefined && CONDITION_WORDS.test(word) && word !== "in")) return false;
        if (isWord && !HOLDERS.test(word)) return (/\bnew\s+[\w$.]+$/.test(before) || USES.test(word)) && !/^\s*(?:\??\.\s*length|\[)/.test(line.slice(right.bracket < 0 ? line.length : right.bracket + 1).slice(0, 40));
        if (!isWord && /[)\]]\s*$|\?\.$/.test(before)) return false;
      } else if (opener === "[" && (isWord || /(?:[)\]}"'`]|\?\.)$/.test(before))) return false;
      else if (opener === "{" && /(?:\)|=>|\$|(?<![\w$])(?:else|try|do|finally))\s*$/.test(before)) return true;
    }
    from = left.bracket;
    to = right.bracket < 0 ? line.length : right.bracket;
  }
}

/** Whether a value with this to its left and right is compared, asked for something or taken as a condition. */
function decides(left: string, right: string): boolean {
  if (CONDITION.test(left)) return true;
  const value = left.replace(LOOP, "").split(VALUE_STARTS).pop()!;
  if (COMPARISON.test(value)) return true;
  const rest = right.split(VALUE_ENDS)[0];
  const method = /^\s*\??\.\s*([\w$]+)/.exec(rest);
  if (method ? !METHODS.test(method[1]) : /^\s*(?:\?\.|[[(]|&&|\?|and\b)/.test(rest)) return true;
  return COMPARISON.test(rest) || /&&|\?|(?<![\w$.])and(?![\w$])/.test(rest);
}

/** `const s = "\u200B"; if (key === s) …`, on the same line. */
function isComparedLater(left: string, line: string, from: number): boolean {
  const name = /([\w$]+)\s*(?::[^=]*)?(?<![=!<>])=(?!=)[^=]*$/.exec(left)?.[1];
  if (!name) return false;
  const word = `(?<![\\w$.])${name.replace(/\$/g, "\\$&")}(?![\\w$])`;
  return new RegExp(`(?:[=!]=\\s*|\\b(?:in|is|case|not)\\s+|[\\w$)\\]]\\[\\s*)${word}|${word}\\s*(?:[=!]=|\\bin\\b|\\.(?:includes|has|indexOf|some)\\b)`).test(sameBlock(line.slice(from + 1, from + NAME_REACH)));
}

/** A piece of code up to the end of the block it starts in, without what strings hold. */
function sameBlock(code: string): string {
  const text = code.replace(/(["'`])(?:\\.|(?!\1)[^\\])*\1/g, '""');
  let depth = 0;
  for (const { index, 0: brace } of text.matchAll(/[{}]/g)) {
    depth += brace === "{" ? 1 : -1;
    if (depth < 0) return text.slice(0, index);
  }
  return text;
}

/** Goes to the left of a place, past strings and pairs of brackets, to the bracket that is open there. */
function lookLeft(line: string, from: number, end: number): Side | undefined {
  const closers: string[] = [];
  let [text, open] = ["", true];
  for (let at = from - 1; at > end; at--) {
    const char = line[at];
    if (QUOTE.test(char)) {
      do at--;
      while (at > end && (line[at] !== char || line[at - 1] === "\\"));
      if (at <= end) return undefined;
      if (open && closers.length === 0) text = '""' + text;
    } else if (char === ")" || char === "]" || char === "}") {
      if (open && closers.length === 0) text = char + text;
      closers.push(OPENERS[char]);
    } else if (char === "(" || char === "[" || char === "{") {
      if (closers.length === 0) return { text, bracket: at };
      if (closers.pop() !== char) return undefined;
      if (open && closers.length === 0) text = char + text;
    } else if (closers.length === 0) {
      if (char === ";") return { text, bracket: -1, statement: true };
      if (char === ",") open = false;
      if (open) text = char + text;
    }
  }
  return end < 0 && closers.length === 0 ? { text, bracket: -1 } : undefined;
}

/** The same to the right. A comment ends the line, and a comma may be all there is to see. */
function lookRight(line: string, from: number, end: number, comment: string, isAlone = false): Side | undefined {
  const closers: string[] = [];
  let [text, open] = ["", true];
  for (let at = from + 1; at < end; at++) {
    const char = line[at];
    if (line.startsWith(comment, at)) return closers.length === 0 ? { text, bracket: -1 } : undefined;
    if (QUOTE.test(char)) {
      do at++;
      while (at < end && line[at] !== char && (line[at] !== "\\" || ++at));
      if (at >= end) return undefined;
      if (open && closers.length === 0) text += '""';
    } else if (char === "(" || char === "[" || char === "{") {
      if (open && closers.length === 0) text += char;
      closers.push(char);
    } else if (char === ")" || char === "]" || char === "}") {
      if (closers.length === 0) return { text, bracket: at };
      if (closers.pop() !== OPENERS[char]) return undefined;
      if (open && closers.length === 0) text += char;
    } else if (closers.length === 0) {
      if (char === ";" || (char === "," && isAlone)) return { text, bracket: -1, statement: true };
      if (char === ",") open = false;
      if (open) text += char;
    }
  }
  // Brackets that a later line closes.
  return end === line.length ? { text, bracket: -1 } : undefined;
}
