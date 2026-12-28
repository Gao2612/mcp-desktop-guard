/**
 * Reads commands for one pattern: a file is downloaded or decoded, and the
 * same file is run later. Between the two the code is on disk, but nobody who
 * reads the source has seen it.
 */

export type Hidden = "decoded" | "downloaded";

/** What a piece of a command does with a file. */
export type FileStep =
  | { kind: "store"; file: string; how: Hidden }
  | { kind: "copy"; from: string; to: string }
  /** With `isCommand`, a file without a folder is looked up as a program. */
  | { kind: "run"; file: string; isCommand?: boolean }
  /** A folder that is added to the search path of programs. */
  | { kind: "path"; folders: string }
  /** `NAME=value`; without a value when that is not written out. */
  | { kind: "name"; name: string; value?: string }
  /** A checksum that is only worked out; `compare` is a test that may use it. */
  | { kind: "hash"; names: string }
  | { kind: "compare"; isLoose: boolean }
  /** `names` is what the check is about; undefined when a list of checksums decides that. A loose check fails without stopping anything by itself. */
  | { kind: "check"; names?: string; isLoose: boolean };

interface Command {
  words: string[];
  /** Where `>` or `>>` sends the output. */
  output?: string;
  /** Where `<` takes the input from. */
  input?: string;
  /** What stands between this command and the next: `|`, `||`, `&&`, `;` or nothing. */
  next: string;
}

const MAX_LENGTH = 20_000;
/** Words in front of a command that do not change which command it is. */
const PREFIX = /^(?:then|do|else|elif|if|while|until|!|time|exec|nohup|nice|setsid|timeout|stdbuf|command|builtin|sudo|doas|env|RUN|CMD|ENTRYPOINT|-|\w+=.*|(?:run|script|command|before_script|after_script|entrypoint|args):|&|@.*)$/;
const INTERPRETER = /^(?:(?:ba|z|da|k|a)?sh|source|\.|python[\d.]*w?|node|nodejs|bun|deno|perl|ruby|php|lua|osascript|pwsh|powershell|cmd|tsx|ts-node)$/i;
const HASH = /^(?:(?:md5|sha1|sha224|sha256|sha384|sha512|b2)sum|shasum|g?sha256sum|md5|sha256)$/;
/** curl options that take a value, so that the value is not taken for an address or a file. */
const CURL_VALUE = /^(?:-[A-Za-z]*[HXdFuAebmrTxCEKwyYzcDt]|--(?:header|request|data\S*|form|user|user-agent|referer|cookie\S*|max-time|connect-timeout|retry\S*|proxy|cacert|cert|key|write-out|range|url-query|resolve))$/;

/** One form for the same file: `./a.sh`, `"a.sh"`, `${DIR}/a.sh` and `$DIR/a.sh`. */
export function fileKey(text: string): string {
  return text
    .replace(/\\/g, "/")
    .replace(/\$\{(\w+)\}/g, "$$$1")
    .replace(/\/\.?(?=\/)/g, "")
    .replace(/^(?:\.\/)+/, "");
}

/** Splits a command line into its commands. Quoted text stays one word; `$(...)` and backticks are read as commands too. */
function commandsOf(text: string): Command[] {
  const commands: Command[] = [];
  let words: string[] = [];
  let word: string | undefined;
  let output: string | undefined;
  let input: string | undefined;
  let next: "output" | "input" | "nothing" | undefined;
  let quote = "";
  const endWord = () => {
    if (word === undefined) return;
    if (next === "output") output = word;
    else if (next === "input") input = word;
    else if (next === undefined) words.push(word);
    next = undefined;
    word = undefined;
  };
  const endCommand = (link: string) => {
    endWord();
    if (words.length > 0 || output !== undefined) commands.push({ words, output, input, next: link });
    else if (commands.length > 0 && link && commands[commands.length - 1].next === "") commands[commands.length - 1].next = link;
    words = [];
    output = input = next = undefined;
  };
  const source = text.slice(0, MAX_LENGTH);
  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    const following = source[i + 1] ?? "";
    if (quote) {
      if (char === quote) quote = "";
      else if (char === "\\" && quote === '"' && /["\\$`]/.test(following)) word = (word ?? "") + source[++i];
      else word = (word ?? "") + char;
    } else if (char === '"' || char === "'") {
      quote = char;
      word ??= "";
    } else if (char === "\\") {
      if (/[\w.]/.test(following)) word = `${word ?? ""}\\`;
      else if (following && following !== "\n") word = (word ?? "") + source[++i];
      else i++;
    } else if (char === "#" && word === undefined) {
      while (i + 1 < source.length && source[i + 1] !== "\n") i++;
    } else if (char === "$" && following === "{") {
      const end = source.indexOf("}", i);
      const stop = end === -1 ? source.length - 1 : end;
      word = (word ?? "") + source.slice(i, stop + 1);
      i = stop;
    } else if (/\s/.test(char)) {
      if (char === "\n") endCommand(";");
      else endWord();
    } else if (char === ">") {
      // `2>` and `&>` send messages elsewhere, not the output.
      if (word === "2" || word === "1") word = undefined;
      const isError = source[i - 1] === "2";
      endWord();
      while (/[>|]/.test(source[i + 1] ?? "")) i++;
      if (source[i + 1] === "&") i += 2;
      else next = isError ? "nothing" : "output";
    } else if (char === "<" && following !== "(") {
      endWord();
      // `<<EOF` and `<<<` are text, not a file.
      const isText = following === "<";
      while (/[<-]/.test(source[i + 1] ?? "")) i++;
      next = isText ? "nothing" : "input";
    } else if (char === "&" && following === ">") {
      endWord();
    } else if (char === "|" || char === "&") {
      const double = following === char;
      if (double) i++;
      endCommand(double ? char + char : char === "|" ? "|" : ";");
    } else if (/[;(){}`]/.test(char) || char === "$" && following === "(") {
      // Braces inside a word are text: `a{b,c}`.
      if (/[{}]/.test(char) && (word !== undefined || !/\s|^$/.test(following))) word = (word ?? "") + char;
      else if (char !== "$") endCommand(char === ";" ? ";" : "");
      else endWord();
    } else word = (word ?? "") + char;
  }
  endCommand("");
  return commands;
}

function withoutPrefix(words: string[]): string[] {
  let at = 0;
  for (; at < words.length && PREFIX.test(words[at]); at++) {
    // `command -v tool` only asks where it is.
    if (words[at] === "command" && /^-[vV]$/.test(words[at + 1] ?? "")) return ["which"];
    // `sudo -u name`, `nice -n 5`, `timeout 10`: options of the prefix itself.
    if (/^(?:sudo|doas|env|nice|setsid|timeout|stdbuf|exec|command)$/.test(words[at])) while (/^(?:-|\d+[smhd]?$)/.test(words[at + 1] ?? "")) at += /^-[ugks]$/.test(words[at + 1]) ? 2 : 1;
  }
  return words.slice(at);
}

const isAddress = (word: string) => /^(?:https?|ftp):\/\//i.test(word) || /^\$\{?\w*(?:URL|URI|LINK|ADDRESS)\w*\}?/i.test(word);

/** The files `curl`, `wget` and PowerShell's equivalents write. */
function downloadedFiles(program: string, args: string[]): string[] {
  const files: string[] = [];
  const isCurl = program === "curl";
  let named = false;
  let remoteName = false;
  let folder = "";
  const addresses: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const long = /^--output(?:-document)?(?:=(.*))?$/.exec(arg);
    const powershell = /^-out(?:f(?:i(?:le?)?)?)?$/i.test(arg) && !isCurl && program !== "wget";
    if (long || powershell || (isCurl && /^-[a-zA-Z#]*o$/.test(arg)) || (program === "wget" && /^-[a-zA-Z]*O$/.test(arg))) {
      const file = long?.[1] ?? args[++i];
      named = true;
      if (file && file !== "-" && !file.startsWith("/dev/")) files.push(file);
    } else if ((isCurl && /^-o./.test(arg)) || (program === "wget" && /^-O./.test(arg))) {
      named = true;
      if (arg !== "-O-") files.push(arg.slice(2));
    } else if (isCurl ? arg === "--output-dir" : program === "wget" && /^(?:-[a-zA-Z]*P|--directory-prefix)$/.test(arg)) folder = `${args[++i] ?? ""}/`;
    else if (isCurl && (/^-[a-zA-Z#]*O[a-zA-Z#]*$/.test(arg) || /^--remote-name/.test(arg))) remoteName = true;
    else if (isCurl && CURL_VALUE.test(arg)) i++;
    else if (isAddress(arg)) addresses.push(arg);
  }
  if (!named && (remoteName || program === "wget"))
    for (const address of addresses) {
      const name = address.replace(/[?#].*$/, "").split("/").slice(3).pop();
      if (name) files.push(name);
    }
  return folder === "/" ? files : files.map((file) => folder + file);
}

const PROGRAM_FOLDER = /(?:^|\/)s?bin$/;

/** Where a file may end up that is moved or copied to a file or into a folder. Without a slash at the end, a name can be either. */
export function movedTo(from: string, to: string, isFolder = false): string[] {
  const target = fileKey(to).replace(/(.)\/$/, "$1");
  const inside = fileKey(`${target}/${from.split("/").pop()!}`);
  return isFolder || /\/$/.test(to) || PROGRAM_FOLDER.test(target) || /^\.\.?$/.test(target) ? [inside] : [target, inside];
}

/** What `mv`, `cp`, `install` and `ln` do. */
function copies(program: string, args: string[]): FileStep[] {
  const files: string[] = [];
  let folder: string | undefined;
  for (let i = 0; i < args.length; i++) {
    if (/^-\w*t$|^--target-directory$/.test(args[i])) folder = args[++i];
    else if (program === "install" && /^-\w*[mog]$/.test(args[i])) i++;
    else if (!args[i].startsWith("-")) files.push(args[i]);
  }
  const target = folder ?? files.pop();
  if (target === undefined) return [];
  return files.flatMap((file) => movedTo(file, target, folder !== undefined || files.length > 1).map((to): FileStep => ({ kind: "copy", from: fileKey(file), to })));
}

function isDecoder(program: string, args: string[]): boolean {
  if (/^(?:g?base64|base32)$/.test(program)) return args.some((arg) => /^(?:-\w*[dD]\w*|--decode)$/.test(arg));
  if (program === "xxd") return args.some((arg) => /^-\w*r/.test(arg));
  return program === "openssl" && args.some((arg) => /^-?(?:base64|enc)$/.test(arg)) && args.includes("-d");
}

/** The file an interpreter is told to run, or the text of the program it is given. */
function runBy(program: string, args: string[]): { file?: string; program?: string } {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (/^(?:run|\/[a-z])$/i.test(arg) && /^(?:deno|bun|cmd)$/i.test(program)) {
      if (/^\/[ck]$/i.test(arg)) return { program: args.slice(i + 1).join(" ") };
      continue;
    }
    if (/^-(?:file|f)$/i.test(arg) && /^(?:pwsh|powershell)$/i.test(program)) return { file: args[i + 1] };
    if (/^(?:-(?:executionpolicy|ep|ex)|-[WX]|--require|-r)$/i.test(arg)) {
      i++;
      continue;
    }
    if (/^(?:-\w*c|-command)$/i.test(arg)) return /sh$|^powershell$/i.test(program) ? { program: args[i + 1] ?? "" } : {};
    if (/^(?:-e|-m|-p|--eval|--check|-n|-V|--version)$/.test(arg)) return {};
    if (!arg.startsWith("-")) return { file: arg };
  }
  return {};
}

/** What a command line does with files, in the order it is written. */
export function fileSteps(text: string, depth = 0): FileStep[] {
  if (depth > 3) return [];
  const steps: FileStep[] = [];
  const commands = commandsOf(text);
  // What flows through the pipe that the current command is part of.
  let flowing: Hidden | undefined;
  let fed = "";
  commands.forEach((command, index) => {
    const isPiped = index > 0 && commands[index - 1].next === "|";
    if (!isPiped) {
      flowing = undefined;
      fed = "";
    }
    const words = withoutPrefix(command.words);
    const named = /^(?:export|local|readonly|declare)$/.test(words[0] ?? "") ? command.words.slice(1) : words.length === 0 ? command.words : [];
    for (const word of named) {
      const [, name, value] = /^([A-Za-z_]\w*)=(.*)$/s.exec(word) ?? [];
      if (name === "PATH") steps.push({ kind: "path", folders: value });
      else if (name) steps.push({ kind: "name", name, value: value && !/[$`*?]/.test(value.replace(/\$\{?\w+\}?/g, "")) ? fileKey(value) : undefined });
    }
    const program = (words[0] ?? "").replace(/\\/g, "/").split("/").pop()!.replace(/\.exe$/i, "");
    const args = words.slice(1);
    const isLoose = !/^(?:&&|\|\|)$/.test(command.next) && !command.words.some((word) => /^(?:if|elif|while|until|!)$/.test(word));
    const isIgnored = command.next === "||" && /^(?:true|:|echo|printf)$/.test(commands[index + 1]?.words[0] ?? "");
    if (/^(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)$/i.test(program)) {
      const files = downloadedFiles(program.toLowerCase(), args);
      for (const file of files) steps.push({ kind: "store", file: fileKey(file), how: "downloaded" });
      if (files.length === 0) flowing = "downloaded";
    } else if (isDecoder(program, args)) flowing = "decoded";
    else if (/^(?:mv|cp|install|ln)$/.test(program)) {
      steps.push(...copies(program, args));
    } else if (program === "ADD") {
      const files = args.filter((arg) => !arg.startsWith("--"));
      if (files.length === 2 && isAddress(files[0]) && !args.some((arg) => arg.startsWith("--checksum="))) steps.push({ kind: "store", file: fileKey(files[1]), how: "downloaded" });
    } else if (program === "openssl" && args[0] === "dgst" && !args.includes("-verify")) steps.push({ kind: "hash", names: fileKey(args.join(" ")) });
    else if (HASH.test(program)) {
      const reads = args.some((arg) => /^(?:-\w*c|--check)$/.test(arg));
      if (reads && !isIgnored) steps.push({ kind: "check", names: isPiped && fed ? fileKey(fed) : undefined, isLoose });
      else if (!reads) steps.push({ kind: "hash", names: fileKey(args.join(" ")) });
    } else if (/^(?:\[\[?|test|grep|cmp|diff|awk)$/.test(program)) {
      // `[ "$(sha256sum a.sh)" = "$SUM" ]`
      if (/\b(?:(?:md5|sha\d+|b2)sum|shasum)\b/.test(args.join(" "))) steps.push({ kind: "hash", names: fileKey(args.join(" ")) });
      // `openssl dgst a.sh | awk '$2 != "..." { exit 1 }'`
      const compares = program === "awk" ? isPiped && /[!=]=[^]*\bexit\b/.test(args.join(" ")) : !/^\[\[?$|^test$/.test(program) || args.some((arg) => /^(?:==?|!=|=~)$/.test(arg));
      if (compares && !isIgnored) steps.push({ kind: "compare", isLoose });
    } else if (/^(?:gpgv?2?|cosign|minisign|openssl|slsa-verifier|signify|gh)$/.test(program)) {
      if ((program.startsWith("gpgv") || args.some((arg) => /^-{0,2}(?:verify(?:-blob|-artifact)?|V|attestation)$/.test(arg))) && !isIgnored) steps.push({ kind: "check", names: fileKey(args.join(" ")), isLoose });
    } else if (/^(?:echo|printf|cat)$/.test(program)) {
      fed = args.join(" ");
      if (/\bGITHUB_PATH\b/.test(command.output ?? "")) steps.push({ kind: "path", folders: fed });
    } else if (INTERPRETER.test(program)) {
      const run = runBy(program, args);
      // `sh < a.sh`, `cat a.sh | sh`
      const sent = command.input ?? (isPiped && commands[index - 1].words[0] === "cat" ? commands[index - 1].words[1] : undefined);
      if (sent && !run.file && run.program === undefined) steps.push({ kind: "run", file: fileKey(sent) });
      if (run.file) steps.push({ kind: "run", file: fileKey(run.file) });
      if (run.program) steps.push(...fileSteps(run.program, depth + 1));
    } else if (words[0]) steps.push({ kind: "run", file: fileKey(words[0]), isCommand: !/[\\/]/.test(words[0]) });
    if (flowing && command.output) steps.push({ kind: "store", file: fileKey(command.output), how: flowing });
    if (flowing && program === "tee") for (const file of args.filter((arg) => !arg.startsWith("-"))) steps.push({ kind: "store", file: fileKey(file), how: flowing });
  });
  return steps.filter((step) => step.kind !== "store" || !step.file.startsWith("/dev/"));
}

/** Whether a check is about a file; `names` is a fileKey. It names it, or a list of checksums decides which files it covers. */
export function covers(names: string | undefined, file: string): boolean {
  if (names === undefined) return true;
  const name = file.slice(file.lastIndexOf("/") + 1);
  for (let at = names.indexOf(name); name && at !== -1; at = names.indexOf(name, at + 1))
    if (!/[\w.-]/.test(names[at - 1] ?? "") && !/[\w-]/.test(names[at + name.length] ?? "")) return true;
  return false;
}

/** Files that were stored unseen, also by the name that starts them. */
class StoredFiles {
  private readonly files = new Map<string, Hidden>();
  /** Programs by name; a shell finds these without their folder. */
  private readonly programs = new Map<string, Set<string>>();
  private readonly searched = new Set<string>();

  get names(): string[] {
    return [...this.files.keys()];
  }

  get(file: string): Hidden | undefined {
    return this.files.get(file);
  }

  set(file: string, how: Hidden): void {
    this.files.set(file, how);
    const name = file.slice(file.lastIndexOf("/") + 1);
    const known = this.programs.get(name);
    if (known) known.add(file);
    else this.programs.set(name, new Set([file]));
  }

  delete(file: string): void {
    this.files.delete(file);
  }

  /** `PATH="$D:$PATH"` */
  search(folders: string): void {
    for (const folder of folders.split(":")) if (folder && !/^\$\{?PATH\}?$/.test(folder)) this.searched.add(fileKey(folder).replace(/(.)\/$/, "$1"));
  }

  /** The stored file that a run starts, if it starts one. */
  startedBy(file: string, isCommand: boolean | undefined): string | undefined {
    if (this.files.has(file)) return file;
    if (!isCommand || file.includes("/")) return undefined;
    return [...(this.programs.get(file) ?? [])].find((stored) => {
      const folder = stored.slice(0, Math.max(0, stored.lastIndexOf("/")));
      return this.files.has(stored) && (PROGRAM_FOLDER.test(folder) || this.searched.has(folder));
    });
  }
}

export interface StoredRun {
  /** Which of the given texts runs the file. */
  at: number;
  how: Hidden;
}

/**
 * Files that these commands, in this order, store unseen and later run without
 * a check in between; each download counts once, however often it is run after
 * that. Where a failing command does not end the script, a check counts only
 * when something is made of its result.
 */
export function storedRuns(texts: readonly string[], stopsOnError = true): StoredRun[] {
  const stored = new StoredFiles();
  const hashed = new Set<string>();
  const values = new Map<string, string>();
  // `F=/tmp/a.sh; curl -o $F ...; sh /tmp/a.sh`
  const settled = (text: string) => fileKey(text.replace(/\$(\w+)/g, (whole, name: string) => values.get(name) ?? whole).slice(0, MAX_LENGTH));
  const found: StoredRun[] = [];
  const reported = new Set<string>();
  const clear = (names: string | undefined) => {
    for (const file of stored.names) if (covers(names, file)) stored.delete(file);
  };
  texts.forEach((text, at) => {
    for (const step of fileSteps(text)) {
      if (step.kind === "store") {
        const file = settled(step.file);
        stored.set(file, step.how);
        reported.delete(file);
      } else if (step.kind === "copy") {
        const how = stored.get(settled(step.from));
        if (how) stored.set(settled(step.to), how);
      } else if (step.kind === "name") {
        // A name that changes is not the file it was before.
        if (step.value === undefined) values.delete(step.name);
        else values.set(step.name, settled(step.value));
      } else if (step.kind === "path") stored.search(settled(step.folders));
      else if (step.kind === "hash") hashed.add(settled(step.names));
      else if (step.kind === "run") {
        const file = stored.startedBy(settled(step.file), step.isCommand);
        if (file === undefined || reported.has(file)) continue;
        reported.add(file);
        found.push({ at, how: stored.get(file)! });
      } else if (step.isLoose && !stopsOnError) continue;
      else if (step.kind === "check") clear(step.names === undefined ? undefined : settled(step.names));
      else {
        for (const names of hashed) clear(names);
        hashed.clear();
      }
    }
  });
  return found;
}

/**
 * The same for steps found in code, where nothing says which comes first: the
 * places that run a file which some step stores unseen.
 */
export function hiddenRuns<At>(steps: readonly { at: At; step: FileStep }[], isChecked: (file: string) => boolean): { at: At; how: Hidden }[] {
  const stored = new StoredFiles();
  const moves: { from: string; to: string }[] = [];
  const checks: (string | undefined)[] = [];
  for (const { step } of steps) {
    if (step.kind === "store") stored.set(step.file, step.how);
    else if (step.kind === "copy" && moves.length < 400) moves.push(step);
    else if (step.kind === "check") checks.push(step.names);
    else if (step.kind === "path") stored.search(step.folders);
  }
  if (stored.names.length === 0) return [];
  // A file that is moved is the same code under another name.
  const origins = new Map(stored.names.map((file) => [file, [file]]));
  for (let changed = true; changed; ) {
    changed = false;
    for (const { from, to } of moves) {
      const how = stored.get(from);
      if (!how || stored.get(to)) continue;
      stored.set(to, how);
      origins.set(to, [to, ...origins.get(from)!]);
      changed = true;
    }
  }
  const found = new Map<At, Hidden>();
  for (const { at, step } of steps) {
    if (step.kind !== "run" || found.has(at)) continue;
    const started = stored.startedBy(step.file, step.isCommand);
    if (started !== undefined && !origins.get(started)!.some((file) => isChecked(file) || checks.some((names) => covers(names, file)))) found.set(at, stored.get(started)!);
  }
  return [...found].map(([at, how]) => ({ at, how }));
}
