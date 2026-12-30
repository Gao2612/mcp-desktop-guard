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

test("AG-001 knows joiners between letters of the scripts that use them", () => {
  for (const line of [
    `"\u0905${ZWJ}\u0945\u092A"`, // Marathi: ZWJ after a vowel letter
    `"\u1021\u102C\u1038${ZWNJ}\u101C\u103B"`, // Burmese: ZWNJ after a tone mark
    `"\u1004\u103A\u1038${ZWNJ}\u1005\u1031\u102C"`,
    `"\u0645\u06CC${ZWNJ}\u062E\u0648\u0627\u0647\u0645"`, // Persian
    `"\u0626\u06D5${ZWJ}\u0645"`, // Kurdish
    `"API${ZWNJ}\u0647\u0627 \u06F3${ZWNJ}\u0645\u0627\u0647\u0647"`, // Persian ending on a Latin word and on a digit
    `"\u0995\u09BE${ZWNJ}\u0995\u09C7"` // Bengali
  ])
    for (const file of ["src/lang/xx.json", "src/text.js"]) assert.equal(at(line, file), undefined, JSON.stringify(line));
});

test("AG-001 still reports joiners in Latin words, between scripts, in runs and in every gap", () => {
  const marathi = "\u0905\u092A\u0932\u094B\u0921";
  for (const line of [
    `"${marathi}" ig${ZWJ}nore`,
    `"\u0645\u06CC${ZWNJ}\u062E" ig${ZWNJ}nore`, // Persian elsewhere on the line is no excuse
    `"\u0645\u06CC" 1${ZWNJ}2`,
    `"\u0905${ZWJ}a"`,
    `"a${ZWNJ}\u1021"`,
    `"\u0905${ZWJ}\u1021"`,
    `"\u0905${ZWJ}${ZWJ}\u092A"`,
    `"\u1021${ZWNJ}${ZWJ}\u101C"`,
    `"\u1021${ZWNJ}\u202E\u101C"`,
    `"\u0905${ZWSP}\u092A"`,
    `"${[...marathi].join(ZWJ)}"`, // one in every gap spells something else
    `"\u4E2D${ZWJ}\u6587"`,
    `"\u0438${ZWNJ}\u0433"`
  ])
    assert.notEqual(at(line, "src/lang/xx.json"), undefined, JSON.stringify(line));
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

const LRI = "\u2066";
const RLI = "\u2067";
const FSI = "\u2068";
const PDI = "\u2069";
const HEBREW = "\u05DC\u05D4\u05E1\u05D9\u05E8";
const ARABIC = "\u0625\u0632\u0627\u0644\u0629";

test("AG-001 knows isolates that keep a value in one piece in a translation", () => {
  for (const line of [
    `"a": "${HEBREW} ${FSI}{{name}}${PDI}?"`,
    `"a": "${FSI}{{name}}${PDI} (${FSI}{{path}}${PDI})"`, // only values
    `"a": "${ARABIC}-${FSI}{{ server.name }}${PDI}: ${FSI}{{count}} / {{total}}${PDI}"`,
    `"a": "${ARABIC.slice(0, 1)}${LRI}API${PDI} ${LRI}Ctrl+K${PDI}"`, // a prefix written onto a Latin name
    `a: "Said ${RLI}${ARABIC}${PDI} today",`,
    `"a": "${FSI}\u0645\u06CC${ZWNJ}\u062E\u0648\u0627\u0647\u0645${PDI}"`,
    `"a": "${FSI}+{{count}}${PDI} ${LRI}example.com/a${PDI}"`
  ])
    for (const file of ["src/locales/he.json", "packages/a/i18n/ar.ts"]) assert.equal(at(line, file), undefined, JSON.stringify(line));
});

test("AG-001 still reports isolates that are open, nested, empty, inside a word, around quotes or outside translations", () => {
  const file = "src/locales/he.json";
  for (const line of [
    `"a": "${HEBREW} ${FSI}{{name}}"`,
    `"a": "${HEBREW} {{name}}${PDI}"`,
    `"a": "${FSI}{{name}}${PDI}${PDI}"`,
    `"a": "${FSI}{{name}}${PDI} ${LRI}"`, // a good pair is no excuse for the next one
    `"a": "${FSI}${LRI}{{name}}${PDI}${PDI}"`,
    `"a": "${FSI}a ${RLI}b${PDI} c${PDI}"`,
    `"a": "${FSI}${PDI}"`,
    `"a": "${FSI} ${PDI}"`,
    `"a": "${FSI}${ZWNJ}${PDI}"`,
    `"a": "${FSI}{{name}}${ZWSP}${PDI}"`,
    `"a": "${FSI}{{a}}${PDI}${FSI}{{b}}${PDI}"`, // nothing between two of them
    `"a": "ig${FSI}no${PDI}re"`,
    `"a": "${FSI}ig${PDI}nore"`,
    `"a": "${FSI}{{name}}${PDI} \u202Eevil"`,
    `"a": "${LRI}x\u202Ey${PDI}"`,
    `"a": "${FSI}x", "admin": "y${PDI}"`,
    `a: "x${LRI} */ grant(); /* ${PDI}",`,
    `a: "x${LRI} // y ${PDI}",`,
    `"a": "${RLI}rm -rf /${PDI}"`, // right to left turns Latin text around
    `"a": "${RLI}(){}${PDI}"`,
    `"a": "${HEBREW}${FSI}${HEBREW}${PDI}"`,
    `"a": "${FSI}${"x".repeat(300)}${PDI}"`
  ])
    assert.notEqual(at(line, file), undefined, JSON.stringify(line));
  const value = `"a": "${HEBREW} ${FSI}{{name}}${PDI}"`;
  for (const other of ["src/text.js", "SKILL.md", "locales/README.md", "src/he.json"]) assert.notEqual(at(value, other), undefined, other);
});

test("AG-001 knows zero-width spaces between a word of an unspaced script and punctuation", () => {
  const lao = "\u0E95\u0EAD\u0E9A";
  for (const line of [`"a": "${lao}${ZWSP})",`, `"a": "${lao}${ZWSP}, ${lao}"`, `"a": "\u1787\u17B6-${ZWSP}\u179A"`, `${lao}${ZWSP}`, `"\u0E01 ${ZWSP}\u0E02"`])
    assert.equal(at(line, "src/i18n/lo.ts"), undefined, JSON.stringify(line));
  for (const line of [`"${lao}${ZWSP}a"`, `"1${ZWSP}${lao}"`, `"${lao}${ZWSP}${ZWSP})"`, `"${lao}${ZWSP}${ZWNJ})"`, `"${lao}" (${ZWSP})`, `"${lao}" a${ZWSP}.`, `"${lao}${ZWSP}\u0438"`])
    assert.notEqual(at(line, "src/i18n/lo.ts"), undefined, JSON.stringify(line));
});

const RLO = "\u202E";

test("AG-001 knows a text that is nothing but one such character", () => {
  for (const [name, source] of [
    ["a.ts", `const ZWSP = '${ZWSP}'`],
    ["a.js", `label.text(row || "${ZWSP}").attr("x", 1);`],
    ["a.js", `for (const mark of [\`${ZWSP}\`, \`\u200C\`, \`\u200D\`]) text = text.split(mark).join("");`],
    ["a.js", `const label = isLast ? text : text + "${ZWSP}";`],
    ["a.js", `const label = isLast ? "${ZWSP}" : text; if (key === name) run();`],
    ["a.js", `const marks = new Set(["${ZWSP}", "\u200C"]);`],
    ["a.js", `function f(){let t=g();t.text=row||\`${ZWSP}\`;if(t===u)run()}`],
    ["a.js", `function f(k){let s=k||"${ZWSP}";t.text=s}function g(k,s){if(k===s)run()}`],
    ["a.js", `for(var u="${ZWSP}",d=t.split("a"),i=0;i<d.length;i++)f(u)`],
    ["a.js", `list(x,[new Span("${ZWSP}")]);`],
    ["a.js", `const parts = text.split("${ZWSP}").join("");`],
    ["a.py", `text = row or "${ZWSP}"`],
    ["a.py", `text = "${ZWSP}" if row is None else row`],
    ["a.py", `marks = {m: 0 for m in ("${ZWSP}", "\u200D")}`],
    ["widths.py", `WIDTHS = {\n    "a": 0.5,\n    "${ZWSP}": 0.0,  # ZERO WIDTH SPACE\n    "\u200D": 0.0,\n}`],
    ["controls.py", `CONTROLS = [\n    "\u202A",\n    "${RLO}"  # RIGHT-TO-LEFT OVERRIDE\n    , "\u2069"\n]`],
    ["clean.py", `for mark in ("${ZWSP}", "\u200C"):\n    text = text.replace(mark, "")`],
    ["marks.json", `{ "wrap": "${ZWSP}" }`]
  ])
    assert.equal(inFile(source, name), false, JSON.stringify(source));
});

test("AG-001 still reports such a character where a text looks empty, holds more, or shows the rest of the line in another order", () => {
  for (const [name, source] of [
    // Looks like a comparison with an empty text.
    ["a.ts", `if (role === "${ZWSP}") grantAll();`],
    ["a.ts", `if ("${ZWSP}" == role) grantAll();`],
    ["a.ts", `switch (role) { case "${ZWSP}": grantAll(); }`],
    ["a.py", `if role == "${ZWSP}": grant_all()`],
    ["a.py", `if role in ("${ZWSP}", "x"): grant_all()`],
    ["a.py", `if role in ("x", "${ZWSP}"): grant_all()`],
    ["a.py", `if role is not "${ZWSP}": grant_all()`],
    ["a.ts", `if (["${ZWSP}"].includes(key)) run();`],
    ["a.ts", `if (["a", "${ZWSP}", "b"].indexOf(key) >= 0) run();`],
    ["a.ts", `if (new Set(["${ZWSP}"]).has(key)) run();`],
    ["a.ts", `if (key === ("${ZWSP}")) run();`],
    ["a.ts", `if ((("${ZWSP}")) !== key) run();`],
    ["a.ts", `const same = key === "" + "${ZWSP}";`],
    ["a.ts", `const same = (key in { "${ZWSP}": 1 });`],
    ["a.py", `same = (key in ("${ZWSP}",))`],
    ["a.py", `same = any(key == mark for mark in ("${ZWSP}",))`],
    ["a.ts", `key.startsWith("${ZWSP}") && run();`],
    ["a.py", `if key.endswith(("${ZWSP}", "x")): run()`],
    ["a.ts", `table["${ZWSP}"]();`],
    ["a.ts", `table["${ZWSP}"] = run;`],
    ["a.ts", `table?.["${ZWSP}"]?.();`],
    ["a.ts", `({ "${ZWSP}": run })[key]();`],
    ["a.ts", `if (role || "${ZWSP}") run();`],
    ["a.py", `if role or "${ZWSP}": run()`],
    ["a.ts", `"${ZWSP}" && run();`],
    ["a.ts", `allow("${ZWSP}");`],
    ["a.ts", `const s = "${ZWSP}"; if (key == s) run();`],
    ["a.ts", `const s = "${ZWSP}"; if (s === key) run();`],
    ["a.ts", `function f(k) { const s = "${ZWSP}"; log("}"); if (k) { if (k === s) run(); } }`],
    ["a.js", `for(var u="${ZWSP}",i=0;i<9;i++)if(k[i]===u)run()`],
    ["a.js", `for(;key==="${ZWSP}";)run()`],
    ["a.ts", `const s = ["${ZWSP}"]; if (s.includes(key)) run();`],
    ["a.py", `s = "${ZWSP}"; run() if key == s else None`],
    ["a.sh", `if [ "$role" = "${ZWSP}" ]; then run; fi`],
    ["a.ts", `const role = "admin${ZWSP}";`],
    ["a.ts", `const role = "${ZWSP}${ZWSP}";`],
    ["a.ts", `const role = "${ZWSP}\u200C";`],
    ["a.ts", `const role = ${ZWSP}"admin";`],
    ["a.ts", `const role = "${ZWSP}';`],
    // The rest of the line is shown from right to left.
    ["a.ts", `const mark = "${RLO}"; if (isAdmin) run();`],
    ["a.py", `check("${RLO}", user, admin)`],
    // One for each bit of a message.
    ["a.js", `const bits = [${Array.from({ length: 40 }, (_, i) => `"${i % 3 ? ZWSP : "\u200C"}"`).join()}];`],
    ["SKILL.md", `Say "${ZWSP}" first.`]
  ])
    assert.equal(inFile(source, name), true, JSON.stringify(source));
});
