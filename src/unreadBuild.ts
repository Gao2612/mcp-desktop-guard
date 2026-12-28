import fs from "node:fs";
import path from "node:path";
import { FileContext, SkippedFile, SupportedLanguage } from "./types.js";

/** Directories to look into before giving up on finding source code in a build output. */
const MAX_DIRECTORIES = 500;
const SOURCE_DIRS = /(?:^|\/)(?:src|source|lib)\//;

interface Scanned {
  rootDir: string;
  files: readonly FileContext[];
  /** Build output directories that were passed over. */
  skippedDirs: readonly string[];
  isSource: (language: SupportedLanguage | null) => boolean;
  languageOf: (file: string) => SupportedLanguage | null;
  /** Whether the scan passes over a file or directory of this name. */
  isPassedOver: (name: string) => boolean;
  /** Whether the caller asked to leave a path out. */
  isExcluded: (relative: string) => boolean;
}

/**
 * Programs that sit in passed-over build output while nothing stands in for
 * them: the entry points of a package.json whose source is not in the target,
 * and build output next to no source code at all. A published package often
 * looks like this, and its README and package.json say nothing about its code.
 */
export function findUnreadBuilds(scanned: Scanned): SkippedFile[] {
  const sources = scanned.files.filter((file) => scanned.isSource(file.language)).map((file) => file.relativePath);
  const found = new Set<string>();
  for (const file of scanned.files)
    if (path.posix.basename(file.relativePath) === "package.json") for (const entry of unreadEntries(scanned, file, sources)) found.add(entry);
  if (sources.length === 0 && found.size === 0)
    for (const dir of scanned.skippedDirs) {
      const example = firstSource(scanned, dir);
      if (example !== undefined) found.add(example);
    }
  return [...found].map((file) => ({ file, reason: "build-output", sourceCode: true }));
}

function unreadEntries(scanned: Scanned, manifest: FileContext, sources: readonly string[]): string[] {
  const home = path.posix.dirname(manifest.relativePath);
  const own = home === "." ? sources : sources.filter((file) => file.startsWith(`${home}/`));
  if (own.some((file) => SOURCE_DIRS.test(home === "." ? file : file.slice(home.length + 1)))) return [];
  const stems = new Set(own.map(stemOf));
  const entries: string[] = [];
  for (const written of entryPoints(manifest.content)) {
    const relative = path.posix.normalize(path.posix.join(home, written.replace(/\\/g, "/")));
    if (relative.startsWith("..") || !relative.split("/").some(scanned.isPassedOver) || scanned.isExcluded(relative)) continue;
    const file = existingFile(scanned, relative);
    if (file !== undefined && !stems.has(stemOf(file))) entries.push(file);
  }
  return entries;
}

function stemOf(file: string): string {
  return path.posix.basename(file).split(".")[0];
}

/** What `main`, `module`, `bin` and `exports` start or load. */
function entryPoints(manifest: string): string[] {
  let parsed: Record<string, unknown> | null;
  try {
    parsed = JSON.parse(manifest) as Record<string, unknown> | null;
  } catch {
    return [];
  }
  const entries: string[] = [];
  const pending: unknown[] = [parsed?.main, parsed?.module, parsed?.bin, parsed?.exports];
  for (let next = pending.pop(); pending.length > 0 || next !== undefined; next = pending.pop()) {
    if (typeof next === "string") entries.push(next);
    else if (next && typeof next === "object")
      pending.push(...Object.entries(next).filter(([key]) => key !== "types").map(([, value]) => value));
  }
  return entries.filter((entry) => !entry.includes("*"));
}

/** Node also finds `dist/index` and `dist` where `dist/index.js` is meant. */
function existingFile({ rootDir, languageOf, isSource }: Scanned, relative: string): string | undefined {
  return [relative, `${relative}.js`, `${relative}/index.js`].find((candidate) => {
    try {
      const file = path.join(rootDir, candidate);
      return fs.statSync(file).isFile() && isSource(languageOf(file));
    } catch {
      return false;
    }
  });
}

function firstSource({ rootDir, languageOf, isSource, isExcluded }: Scanned, dir: string): string | undefined {
  const pending = [dir];
  for (let visited = 0; pending.length > 0 && visited < MAX_DIRECTORIES; visited++) {
    const current = pending.shift()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(path.join(rootDir, current), { withFileTypes: true });
    } catch {
      return `${current}/`;
    }
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const relative = `${current}/${entry.name}`;
      if (isExcluded(relative)) continue;
      if (entry.isDirectory()) pending.push(relative);
      else if (entry.isFile() && isSource(languageOf(path.join(rootDir, relative)))) return relative;
    }
  }
  return undefined;
}
