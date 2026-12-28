import test from "node:test";
import assert from "node:assert/strict";
import { findHiddenCharacter, hasOnlyStrays } from "../src/hiddenUnicode.js";

const ZWSP = "\u200B";
const ZWNJ = "\u200C";
const ZWJ = "\u200D";
const at = (line: string, file = "src/text.js") => findHiddenCharacter(line, file)?.index;

test("AG-001 knows the joiners that normal spelling needs", () => {
  for (const line of [
    `weekdays: "\u0DB6\u0DCA${ZWJ}\u0DBB\u0DC4"`, // Sinhala
    `"\u0915\u094D${ZWJ}\u0937 \u0915\u094D${ZWNJ}\u0937"`, // Devanagari
    `"\u0C95\u0CCD${ZWNJ}\u0C95"`, // Kannada
    `"\u0645\u06CC${ZWNJ}\u062E\u0648\u0627\u0647\u0645"`, // Persian
    `"\u1781\u17D2\u1798\u17C2${ZWSP}\u1781"`.replace("\u17C2", ""), // Khmer
    `"\u{1F468}${ZWJ}\u{1F4BB} and \u{1F469}${ZWJ}\u{1F680}"`,
    `"\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}"`,
    `const LEADING = /^(?:\\s|\\p{Extended_Pictographic}|\uFE0F|${ZWJ})+/u;`,
    `text = text.replace(/[${ZWSP}${ZWNJ}${ZWJ}]/g, "");`,
    `/[${ZWSP}-${ZWJ}]/g,`
  ])
    assert.equal(at(line), undefined, JSON.stringify(line));
});

test("AG-001 still reports hidden text next to a normal joiner", () => {
  const sinhala = `\u0DB6\u0DCA${ZWJ}\u0DBB`;
  for (const line of [
    `Format notes.${ZWSP}`,
    `"${sinhala}" ab${ZWJ}cd`,
    `"\u{1F468}${ZWJ}\u{1F4BB}" ab${ZWSP}cd`,
    `\u0DB6\u0DCA${ZWJ}${ZWNJ}${ZWJ}\u0DBB`,
    `\u0645\u06CC${ZWNJ}${ZWNJ}\u062E`,
    `\u{1F468}${ZWJ}${ZWJ}\u{1F4BB}`,
    `th\u0E01${ZWSP}is`,
    `\u202Eevil`
  ])
    assert.notEqual(at(line), undefined, JSON.stringify(line));
});

test("AG-001 is not switched off by a pattern on the same line", () => {
  const tags = [..."ignore"].map((letter) => String.fromCodePoint(0xe0000 + letter.charCodeAt(0))).join("");
  for (const line of [
    `text.replace("a", "b"); // no${ZWSP}te`,
    `// plain${ZWSP} words /;`,
    `/* plain${ZWSP} words */;`,
    `const E = /\\p{Extended_Pictographic}/u; // ab${ZWJ}cd`,
    `text.replace("a${tags}", "b")`,
    `text.replace("${`${ZWSP}${ZWNJ}`.repeat(20)}", "b")`,
    `\u{1F3F4}${tags}${tags}`
  ])
    assert.notEqual(at(line), undefined, JSON.stringify(line));
});

test("AG-001 allows ZWNJ in translation files, one at a time", () => {
  assert.equal(at(`"Auf${ZWNJ}lage"`, "src/locales/de.json"), undefined);
  assert.notEqual(at(`"Auf${ZWNJ}${ZWNJ}lage"`, "src/locales/de.json"), undefined);
  assert.notEqual(at(`"Auf${ZWNJ}lage"`, "src/text.js"), undefined);
});

const inFile = (content: string, file: string) => content.split("\n").some((line) => findHiddenCharacter(line, file, hasOnlyStrays(content, file)));

test("AG-001 allows a few stray zero-width spaces in translation files", () => {
  assert.ok(!inFile(`{ "a": "to the AI ${ZWSP}${ZWSP}node is", "b": "Done.${ZWSP}" }`, "web/i18n/en/chat.json"));
  assert.ok(!inFile(`"a": "\u6B63\u6587${ZWSP}\u5B57\u6BB5"`, "src/locales/zh/common.ts"));
});

test("AG-001 still reports zero-width spaces in translations that are many, long, mixed or inside a word", () => {
  const file = "web/i18n/en/chat.json";
  for (const content of [
    `"a": "ig${ZWSP}nore"`,
    `"a": "the ${ZWSP.repeat(3)}node"`,
    `"a": "the ${ZWSP}${ZWNJ}node"`,
    `"a": "the ${ZWSP}\u202Enode"`,
    Array.from({ length: 4 }, () => `"a": "the ${ZWSP}node"`).join("\n")
  ])
    assert.ok(inFile(content, file), JSON.stringify(content));
  for (const other of ["SKILL.md", "src/chat.json", "locales/README.md", "docs/i18n/guide.md"]) assert.ok(inFile(`the ${ZWSP}node`, other), other);
});
