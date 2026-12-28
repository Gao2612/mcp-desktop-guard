import { FileContext, Finding } from "./types.js";

/** Folders and name parts that say which module format a build is in. */
const FORMAT_FOLDER = /^(?:dist-|build-)?(?:esm|es|cjs|umd|mjs|commonjs|module|es20\d\d|es[5-9])$/i;
const FORMAT_NAME = /(?:[.-](?:esm|es|cjs|umd|mjs|module|common))?\.(?:c|m)?js$/i;

/** The path without its module format: the same for `dist/esm/a.js`, `dist/cjs/a.cjs` and `dist/a.umd.js`. */
function withoutFormat(file: string): string | undefined {
  if (!FORMAT_NAME.test(file)) return undefined;
  const folders = file.split("/");
  const name = folders.pop()!.replace(FORMAT_NAME, "");
  return [...folders.map((folder) => folder.replace(/^(dist|build)-.*/i, (whole, base: string) => (FORMAT_FOLDER.test(whole) ? base : whole))).filter((folder) => !FORMAT_FOLDER.test(folder)), name].join("/");
}

/** Whether at least half of the smaller file is also in the other one, line by line. */
function isMostlySame(a: FileContext, b: FileContext): boolean {
  const [small, large] = [a, b].map(({ lines }) => new Set(lines.map((line) => line.trim()).filter((line) => line.length > 10))).sort((x, y) => x.size - y.size);
  let shared = 0;
  for (const line of small) if (large.has(line)) shared++;
  return small.size > 0 && shared * 2 >= small.size;
}

/**
 * Packages ship the same code once for `import` and once for `require`. A
 * finding that is in both is one problem: it is kept once, with the other
 * places listed. What only one of the files has stays a finding of its own.
 */
export function mergeFormatCopies(findings: readonly Finding[], files: readonly FileContext[]): Finding[] {
  const byPath = new Map(files.map((file) => [file.relativePath, file]));
  const same = new Map<string, boolean>();
  const isCopy = (a: string, b: string): boolean => {
    const key = `${a}\n${b}`;
    let known = same.get(key);
    if (known === undefined) {
      const [first, second] = [byPath.get(a), byPath.get(b)];
      same.set(key, (known = first !== undefined && second !== undefined && isMostlySame(first, second)));
    }
    return known;
  };
  const kept: Finding[] = [];
  /** By path, rule and code: where in `kept` such findings are. */
  const groups = new Map<string, number[]>();
  for (const finding of findings) {
    const path = withoutFormat(finding.file);
    const key = JSON.stringify([path, finding.ruleId, finding.severity, finding.snippet]);
    const group = groups.get(key) ?? [];
    // The second `eval(x)` of one file belongs to the second of the other.
    const at = path === undefined ? undefined : group.find((index) => isElsewhere(kept[index], finding.file) && isCopy(kept[index].file, finding.file));
    if (at !== undefined) {
      kept[at] = { ...kept[at], alsoAt: [...(kept[at].alsoAt ?? []), { file: finding.file, line: finding.line }] };
      continue;
    }
    groups.set(key, group);
    group.push(kept.push(finding) - 1);
  }
  return kept;
}

/** Whether a finding has no place in a file yet. */
function isElsewhere(finding: Finding, file: string): boolean {
  return finding.file !== file && !finding.alsoAt?.some((place) => place.file === file);
}

/** " The same code is also in ..." for reports, or nothing. */
export function describeCopies(finding: Finding): string {
  if (!finding.alsoAt?.length) return "";
  return ` The same code is also in ${finding.alsoAt.map(({ file, line }) => `${file}:${line}`).join(", ")}; it is counted once.`;
}
