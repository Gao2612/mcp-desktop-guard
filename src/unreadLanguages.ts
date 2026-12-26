import path from "node:path";
import type { UnreadLanguage } from "./types.js";

/** Source code this tool has no parser or rules for, by extension. */
const UNREAD_EXTENSIONS: Record<string, string[]> = {
  Rust: [".rs"],
  Java: [".java"],
  Kotlin: [".kt", ".kts"],
  Scala: [".scala"],
  Groovy: [".groovy", ".gradle"],
  Clojure: [".clj", ".cljs", ".cljc"],
  "C/C++": [".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"],
  "Objective-C": [".m", ".mm"],
  "C#": [".cs"],
  "F#": [".fs", ".fsx"],
  "Visual Basic": [".vb", ".vbs"],
  Swift: [".swift"],
  Dart: [".dart"],
  PHP: [".php", ".phtml"],
  Ruby: [".rb"],
  Perl: [".pl", ".pm"],
  Lua: [".lua"],
  Elixir: [".ex", ".exs"],
  Erlang: [".erl"],
  Haskell: [".hs"],
  OCaml: [".ml"],
  Zig: [".zig"],
  Nim: [".nim"],
  Julia: [".jl"],
  R: [".r"],
  Solidity: [".sol"],
  CoffeeScript: [".coffee"],
  Svelte: [".svelte"],
  Astro: [".astro"],
  "Python (.pyw/.pyx)": [".pyw", ".pyx"],
  "Jupyter notebook": [".ipynb"],
  "Shell (zsh/fish/ksh)": [".zsh", ".fish", ".ksh"],
  PowerShell: [".ps1", ".psm1"],
  "Windows batch": [".bat", ".cmd"]
};

const LANGUAGE_BY_EXTENSION = new Map(
  Object.entries(UNREAD_EXTENSIONS).flatMap(([language, extensions]) => extensions.map((ext) => [ext, language] as const))
);

/** Counts source files that a scan came across but cannot read. */
export class UnreadLanguageCounter {
  private readonly byLanguage = new Map<string, UnreadLanguage>();

  add(filePath: string, relativePath: string): void {
    const extension = path.extname(filePath).toLowerCase();
    const language = LANGUAGE_BY_EXTENSION.get(extension);
    if (!language) return;
    const entry = this.byLanguage.get(language) ?? { language, files: 0, extensions: [], example: relativePath };
    entry.files += 1;
    if (!entry.extensions.includes(extension)) entry.extensions.push(extension);
    this.byLanguage.set(language, entry);
  }

  /** Most files first. */
  list(): UnreadLanguage[] {
    return [...this.byLanguage.values()].sort((a, b) => b.files - a.files || a.language.localeCompare(b.language));
  }
}
