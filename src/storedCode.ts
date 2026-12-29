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
  /** An archive is unpacked into a folder, or only `members` of it. `how` is for one that comes through a pipe; then `from` is only its name. */
  | { kind: "unpack"; from?: string; how?: Hidden; to: string; members: string[] }
  /** A file that the script writes itself, or a folder that is made with everything in it, such as a virtual environment. */
  | { kind: "own"; file: string; isFolder?: boolean }
  /** Another working folder; without `to` it is not known. A new step or container layer starts in `WORKDIR` again. */
  | { kind: "cd"; to?: string; isBase?: boolean }
  | { kind: "start" }
  /** `( ... )`, after which the working folder is what it was. */
  | { kind: "group"; isOpen: boolean }
  /** With `isCommand`, a file without a folder is looked up as a program. */
  | { kind: "run"; file: string; isCommand?: boolean }
  /** A folder that is added to the search path of programs. */
  | { kind: "path"; folders: string }
  /** `NAME=value`; without a value when that is not written out. `$(mktemp -d)` is a folder of its own. */
  | { kind: "name"; name: string; value?: string; isTemporary?: boolean }
  /** A checksum that is only worked out; `compare` is a test that may use it. */
  | { kind: "hash"; names: string }
  | { kind: "compare"; isLoose: boolean; isIgnored: boolean }
  /** `names` is what the check is about; undefined when a list of checksums decides that. A loose check fails without stopping anything by itself; an ignored one is followed by `|| true`. */
  | { kind: "check"; names?: string; isLoose: boolean; isIgnored: boolean };

interface Command {
  words: string[];
  /** Where `>` or `>>` sends the output. */
  output?: string;
  /** `>>` */
  isAppended: boolean;
  /** How many parentheses are open around it. */
  depth: number;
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
  let isAppended = false;
  let depth = 0;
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
    if (words.length > 0 || output !== undefined) commands.push({ words, output, isAppended, depth, input, next: link });
    else if (commands.length > 0 && link && commands[commands.length - 1].next === "") commands[commands.length - 1].next = link;
    words = [];
    output = input = next = undefined;
    isAppended = false;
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
    } else if (char === "⟦") {
      // A part of a path that the code does not settle, such as `⟦os.tmpdir()⟧`, is one piece.
      const start = i;
      for (let open = 1; open > 0 && i + 1 < source.length; ) open += { "⟦": 1, "⟧": -1 }[source[++i]] ?? 0;
      word = (word ?? "") + source.slice(start, i + 1);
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
      if (following === ">") isAppended = true;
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
      else if (char !== "$") {
        endCommand(char === ";" ? ";" : "");
        if (char === "(") depth++;
        else if (char === ")") depth = Math.max(0, depth - 1);
      } else endWord();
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

const nameInAddress = (address: string): string | undefined => address.replace(/[?#].*$/, "").split("/").slice(3).pop() || undefined;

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
      const name = nameInAddress(address);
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

interface Unpacked {
  /** The archive; undefined when it is read from standard input. */
  from?: string;
  to: string;
  members: string[];
  /** Sent to standard output instead of written to files. */
  isPrinted: boolean;
}

/** Short options of `tar` that take a value. */
const TAR_VALUE = /[fCITXbKNHVg]/;

/** What `tar x`, `unzip`, `7z x` and `Expand-Archive` unpack. */
function unpackedBy(program: string, args: string[]): Unpacked | undefined {
  const words: string[] = [];
  const options = new Map<string, string>();
  if (/^(?:bsd|g)?tar$/.test(program)) {
    let flags = "";
    for (let i = 0; i < args.length; i++) {
      const long = /^--([\w-]+)(?:=(.*))?$/s.exec(args[i]);
      if (long) {
        const [, name, value] = long;
        if (/^(?:extract|get)$/.test(name)) flags += "x";
        else if (name === "to-stdout") flags += "O";
        else options.set({ file: "f", directory: "C" }[name] ?? name, value ?? (/^(?:file|directory|strip-components|exclude|use-compress-program|files-from|transform)$/.test(name) ? (args[++i] ?? "") : ""));
      } else if (args[i].startsWith("-") && args[i] !== "-") {
        const at = args[i].search(TAR_VALUE);
        flags += at === -1 ? args[i] : args[i].slice(0, at);
        if (at > 0) options.set(args[i][at], args[i].slice(at + 1) || (args[++i] ?? ""));
      } else if (i === 0) {
        // `tar xzfC a.tgz dir`: the values follow in the order of the letters.
        flags += args[0];
        for (const letter of args[0]) if (TAR_VALUE.test(letter)) options.set(letter, args[++i] ?? "");
      } else words.push(args[i]);
    }
    if (!flags.includes("x")) return undefined;
    const strip = Number(options.get("strip-components") ?? options.get("strip") ?? 0) || 0;
    const from = options.get("f");
    return { from: from === "-" ? undefined : from, to: options.get("C") ?? "", members: words.map((word) => word.replace(/^\.\//, "").split("/").slice(strip).join("/")), isPrinted: flags.includes("O") };
  }
  if (program === "unzip") {
    let flags = "";
    for (let i = 0; i < args.length && args[i] !== "-x"; i++) {
      if (/^-\w*[dP]$/.test(args[i])) options.set(args[i].slice(-1), args[++i] ?? "");
      else if (/^-d./.test(args[i])) options.set("d", args[i].slice(2));
      else if (args[i].startsWith("-")) flags += args[i];
      else words.push(args[i]);
    }
    const [from, ...members] = words;
    if (from === undefined || /[ltvZ]/.test(flags)) return undefined;
    return { from, to: options.get("d") ?? "", members: flags.includes("j") ? members.map((member) => member.split("/").pop()!) : members, isPrinted: /[pc]/.test(flags) };
  }
  if (/^7z[ar]?$/.test(program) && /^[xe]$/.test(args[0] ?? "")) {
    const [from, ...members] = args.slice(1).filter((arg) => !arg.startsWith("-"));
    return from === undefined ? undefined : { from, to: args.find((arg) => /^-o./.test(arg))?.slice(2) ?? "", members, isPrinted: args.includes("-so") };
  }
  if (/^expand-archive$/i.test(program)) {
    for (let i = 0; i < args.length; i++) {
      if (/^-(?:literal)?path$/i.test(args[i])) options.set("path", args[++i] ?? "");
      else if (/^-destinationpath$/i.test(args[i])) options.set("to", args[++i] ?? "");
      else if (!args[i].startsWith("-")) words.push(args[i]);
    }
    const from = options.get("path") ?? words.shift();
    return from === undefined ? undefined : { from, to: options.get("to") ?? words.shift() ?? "", members: [], isPrinted: false };
  }
  return undefined;
}

const COMPRESSED = /\.(?:gz|bz2|xz|zst|lz4|Z)$/;

/** The file that `gunzip` and its relatives unpack, and whether the result goes to standard output. */
function decompressedBy(program: string, args: string[]): { from: string; isPrinted: boolean } | undefined {
  const isReader = /^(?:g|bz|xz|zstd?)cat$/.test(program);
  if (!isReader && !/^(?:gunzip|bunzip2|unxz|unzstd)$/.test(program) && !(/^(?:gzip|bzip2|xz|zstd)$/.test(program) && args.some((arg) => /^(?:-\w*d\w*|--decompress|--uncompress)$/.test(arg)))) return undefined;
  const from = args.find((arg) => !arg.startsWith("-"));
  return from === undefined ? undefined : { from, isPrinted: isReader || args.some((arg) => /^(?:-\w*c\w*|--stdout|--to-stdout)$/.test(arg)) };
}

/** What `"$(mktemp -d)"` stands for: a folder of its own. */
const TEMPORARY = /^(?:\$\(|`)\s*mktemp\b/;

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

/** `RUN ["sh", "a.sh"]` and the like, as the command line it stands for. */
function withoutExecForm(text: string): string {
  const [, start, list] = /^(\s*(?:RUN|CMD|ENTRYPOINT|ADD|COPY)\s+(?:--\S+\s+)*)(\[.*\])\s*$/s.exec(text.slice(0, MAX_LENGTH)) ?? [];
  if (!list) return text;
  try {
    const words: unknown[] = JSON.parse(list);
    return words.every((word) => typeof word === "string") ? start + words.map((word) => JSON.stringify(word)).join(" ") : text;
  } catch {
    // Docker reads such a line as a shell command as well.
    return text;
  }
}

/** What a command line does with files, in the order it is written. */
export function fileSteps(text: string, depth = 0): FileStep[] {
  if (depth > 3) return [];
  const steps: FileStep[] = [];
  const commands = commandsOf(withoutExecForm(text));
  // What flows through the pipe that the current command is part of.
  let flowing: Hidden | undefined;
  /** The name of the file that flows, and whether it is only a name for what comes from the network. */
  let source: string | undefined;
  let fed = "";
  const groups: number[] = [];
  const leave = (depth: number) => {
    for (; groups.length > 0 && groups[groups.length - 1] > depth; groups.pop()) steps.push({ kind: "group", isOpen: false });
  };
  if (/^\s*(?:RUN\s|(?:-\s+)?(?:run|script|command|before_script|after_script):)/.test(text)) steps.push({ kind: "start" });
  else if (/^\s*\)/.test(text)) steps.push({ kind: "cd" });
  commands.forEach((command, index) => {
    leave(command.depth);
    const isPiped = index > 0 && commands[index - 1].next === "|";
    if (!isPiped) {
      flowing = source = undefined;
      fed = "";
    }
    const words = withoutPrefix(command.words);
    const named = /^(?:export|local|readonly|declare)$/.test(words[0] ?? "") ? command.words.slice(1) : words.length === 0 ? command.words : [];
    for (const word of named) {
      const [, name, value] = /^([A-Za-z_]\w*)=(.*)$/s.exec(word) ?? [];
      if (name === "PATH") steps.push({ kind: "path", folders: value });
      else if (name && (TEMPORARY.test(value) || (!value && commands[index + 1]?.words[0] === "mktemp"))) steps.push({ kind: "name", name, isTemporary: true });
      else if (name) steps.push({ kind: "name", name, value: value && !/[$`*?]/.test(value.replace(/\$\{?\w+\}?/g, "")) ? fileKey(value) : undefined });
    }
    const program = (words[0] ?? "").replace(/\\/g, "/").split("/").pop()!.replace(/\.exe$/i, "");
    const args = words.slice(1);
    // `./install`, `/opt/node/bin/node app.js`: also a program that is known by name can come from somewhere.
    if (/[\\/]/.test(words[0] ?? "")) steps.push({ kind: "run", file: fileKey(words[0]) });
    const isLoose = !/^(?:&&|\|\|)$/.test(command.next) && !command.words.some((word) => /^(?:if|elif|while|until|!)$/.test(word));
    const unpacked = unpackedBy(program, args);
    const decompressed = decompressedBy(program, args);
    const isIgnored = command.next === "||" && /^(?:true|:|echo|printf)$/.test(commands[index + 1]?.words[0] ?? "");
    if (/^(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)$/i.test(program)) {
      const files = downloadedFiles(program.toLowerCase(), args);
      for (const file of files) steps.push({ kind: "store", file: fileKey(file), how: "downloaded" });
      if (files.length === 0) {
        flowing = "downloaded";
        source = args.find(isAddress)?.replace(/[?#].*$/, "").split("/").pop();
      }
    } else if (isDecoder(program, args)) flowing = "decoded";
    else if (unpacked) {
      const from = unpacked.from === undefined ? (command.input ?? source) : unpacked.from;
      const how = unpacked.from === undefined && command.input === undefined ? flowing : undefined;
      if (!unpacked.isPrinted) {
        if (from !== undefined || how) steps.push({ kind: "unpack", from: from === undefined ? undefined : fileKey(from), how, to: fileKey(unpacked.to), members: unpacked.members.map(fileKey) });
        flowing = source = undefined;
      } else if (from !== undefined && !how) source = from;
    } else if (decompressed) {
      const { from, isPrinted } = decompressed;
      if (isPrinted) source = from;
      else if (COMPRESSED.test(from)) steps.push({ kind: "copy", from: fileKey(from), to: fileKey(from.replace(COMPRESSED, "")) });
    } else if (/^(?:cd|pushd|popd|WORKDIR)$/.test(program)) {
      const to = args.find((arg) => !/^-./.test(arg));
      if (command.depth > (groups[groups.length - 1] ?? 0)) {
        groups.push(command.depth);
        steps.push({ kind: "group", isOpen: true });
      }
      const isTemporary = to === undefined ? commands[index + 1]?.words[0] === "mktemp" : TEMPORARY.test(to);
      const isKnown = to !== undefined && to !== "-" && !/[`(*?]/.test(to);
      steps.push({ kind: "cd", to: isTemporary ? "/tmp/mktemp-" : isKnown ? fileKey(to) : undefined, isBase: program === "WORKDIR" });
    } else if (program === "FROM") steps.push({ kind: "cd", isBase: true });
    else if (/^(?:mv|cp|install|ln)$/.test(program)) {
      steps.push(...copies(program, args));
    } else if (/^(?:ADD|COPY)$/.test(program)) {
      const files = args.filter((arg) => !arg.startsWith("--"));
      if (!files.some(isAddress)) steps.push(...copies("cp", files));
      const target = files.pop();
      if (target !== undefined && !args.some((arg) => arg.startsWith("--checksum=")))
        for (const address of files.filter(isAddress)) {
          // Into a folder, a file keeps the name it has in its address.
          const file = /(?:^|\/)\.{0,2}$/.test(target) ? nameInAddress(address) : "";
          if (file !== undefined) steps.push({ kind: "store", file: fileKey(file ? `${target}/${file}` : target), how: "downloaded" });
        }
    } else if (program === "openssl" && args[0] === "dgst" && !args.includes("-verify")) steps.push({ kind: "hash", names: fileKey(args.join(" ")) });
    else if (HASH.test(program)) {
      const reads = args.some((arg) => /^(?:-\w*c|--check)$/.test(arg));
      if (reads) steps.push({ kind: "check", names: isPiped && fed ? fileKey(fed) : undefined, isLoose, isIgnored });
      else steps.push({ kind: "hash", names: fileKey(args.join(" ")) });
    } else if (/^(?:\[\[?|test|grep|cmp|diff|awk)$/.test(program)) {
      // `[ "$(sha256sum a.sh)" = "$SUM" ]`
      if (/\b(?:(?:md5|sha\d+|b2)sum|shasum)\b/.test(args.join(" "))) steps.push({ kind: "hash", names: fileKey(args.join(" ")) });
      // `openssl dgst a.sh | awk '$2 != "..." { exit 1 }'`
      const compares = program === "awk" ? isPiped && /[!=]=[^]*\bexit\b/.test(args.join(" ")) : !/^\[\[?$|^test$/.test(program) || args.some((arg) => /^(?:==?|!=|=~)$/.test(arg));
      if (compares) steps.push({ kind: "compare", isLoose, isIgnored });
    } else if (/^(?:gpgv?2?|cosign|minisign|openssl|slsa-verifier|signify|gh)$/.test(program)) {
      if ((program.startsWith("gpgv") || args.some((arg) => /^-{0,2}(?:verify(?:-blob|-artifact)?|V|attestation)$/.test(arg)))) steps.push({ kind: "check", names: fileKey(args.join(" ")), isLoose, isIgnored });
    } else if (/^(?:echo|printf|cat)$/.test(program)) {
      fed = args.join(" ");
      if (program === "cat" && args.length === 1 && !flowing) source = args[0];
      if (/\bGITHUB_PATH\b/.test(command.output ?? "")) steps.push({ kind: "path", folders: fed });
    } else if (program === "git" && args.includes("clone")) {
      const [, , folder] = args.filter((arg) => !arg.startsWith("-") && !/^\d+$/.test(arg));
      if (folder) steps.push({ kind: "own", file: fileKey(folder), isFolder: true });
    } else if (INTERPRETER.test(program)) {
      const run = runBy(program, args);
      const environment = /^python/.test(program) && args[0] === "-m" && /^(?:venv|virtualenv)$/.test(args[1] ?? "") ? args.slice(2).find((arg) => !arg.startsWith("-")) : undefined;
      if (environment) steps.push({ kind: "own", file: fileKey(environment), isFolder: true });
      // `sh < a.sh`, `cat a.sh | sh`
      const sent = command.input ?? (isPiped && commands[index - 1].words[0] === "cat" ? commands[index - 1].words[1] : undefined);
      if (sent && !run.file && run.program === undefined) steps.push({ kind: "run", file: fileKey(sent) });
      if (run.file) steps.push({ kind: "run", file: fileKey(run.file) });
      if (run.program) steps.push(...fileSteps(run.program, depth + 1));
    } else if (words[0] && !/[\\/]/.test(words[0])) steps.push({ kind: "run", file: fileKey(words[0]), isCommand: true });
    if (flowing && command.output) steps.push({ kind: "store", file: fileKey(command.output), how: flowing });
    else if (source !== undefined && command.output) steps.push({ kind: "copy", from: fileKey(source), to: fileKey(command.output) });
    else if (command.output && !command.isAppended) steps.push({ kind: "own", file: fileKey(command.output) });
    if (flowing && program === "tee") for (const file of args.filter((arg) => !arg.startsWith("-"))) steps.push({ kind: "store", file: fileKey(file), how: flowing });
  });
  leave(0);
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

interface Stored {
  how: Hidden;
  /** Every name it went by, first the one it was downloaded under. */
  trail: string[];
  /** It was checked, but nothing came of the result. */
  isUnheeded?: boolean;
}

const MAX_TRAIL = 20;
const MAX_NOTED = 2_000_000;
/** Folders that hold more than what one archive puts there. */
const SHARED_FOLDER =
  /^(?:|\.\.?|\/|~|\$(?:HOME|PWD|TMPDIR|TEMP|TMP|RUNNER_TEMP|GITHUB_WORKSPACE|PREFIX)|(?:~|\$HOME|\/root|\/home\/[^/]+)(?:\/\.local(?:\/(?:share|lib))?)?|(?:\/usr)?(?:\/local)?(?:\/(?:s?bin|lib(?:64|exec)?|share|src|opt|etc|include))?|\/(?:var\/)?tmp|\/(?:opt|app|src|srv|code|work|workspace|build|home|root|mnt|data)|.*\/s?bin|⟦[^⟧]*(?:homedir|tmpdir|gettempdir|cwd|getPath|getAppPath|expanduser|Path\.home)[^⟧]*⟧)$/;
const ARCHIVE = /(?:\.(?:tar|t?gz|tgz|tbz2?|txz|bz2|xz|zst|zip|7z))+$/i;

const parentOf = (file: string) => file.slice(0, Math.max(0, file.lastIndexOf("/")));
const nameOf = (file: string) => file.slice(file.lastIndexOf("/") + 1);
const inFolder = (folder: string, file: string) => (folder === "" ? file : fileKey(`${folder}/${file}`));

/** Folders that `tool-1.2-linux.tar.gz` may hold: `tool-1.2-linux` and `tool-1.2`. */
function foldersNamed(archive: string): string[] {
  let name = ARCHIVE.test(archive) ? nameOf(archive).replace(ARCHIVE, "") : "";
  const found: string[] = [];
  for (; name && found.length < 8; name = name.replace(/(?:^|[-_])[^-_]*$/, "")) if (found.length === 0 || /[\d$⟦]/.test(name)) found.push(name);
  return found;
}

/** Files that were stored unseen, also by the name that starts them. */
class StoredFiles {
  private readonly files = new Map<string, Stored>();
  /** Folders that an archive was unpacked into, with everything in them. */
  private readonly folders = new Map<string, Stored>();
  /** Files in such folders that came from elsewhere. */
  private readonly own = new Set<string>();
  private readonly ownFolders = new Set<string>();
  /** Names such as `$TMPDIR` that stand for a new folder here. */
  private readonly fresh = new Set<string>();
  /** Programs by name; a shell finds these without their folder. */
  private readonly programs = new Map<string, Set<string>>();
  private readonly searched = new Set<string>();
  private noted = 0;

  get isEmpty(): boolean {
    return this.files.size === 0 && this.folders.size === 0;
  }

  /** A file or an unpacked folder, by its own name or as a part of an unpacked folder. */
  get(file: string): Stored | undefined {
    const known = this.files.get(file);
    if (known || this.folders.size === 0 || this.own.has(file)) return known;
    for (let folder = file, depth = 0; folder && depth < 40; folder = parentOf(folder), depth++) {
      if (this.ownFolders.has(folder)) return undefined;
      const holder = this.folders.get(folder);
      if (holder) return holder;
    }
    return undefined;
  }

  has(file: string): boolean {
    return this.files.has(file) || this.folders.has(file);
  }

  set(file: string, how: Hidden, source?: Stored): void {
    this.files.set(file, movedOn({ how, trail: [], ...source }, file));
    this.own.delete(file);
    const known = this.programs.get(nameOf(file));
    if (known) known.add(file);
    else this.programs.set(nameOf(file), new Set([file]));
  }

  /** What is copied is the same code under another name; a folder brings all it holds. */
  copy(from: string, to: string): boolean {
    const source = this.get(from);
    if (!source || from === to) return false;
    this.set(to, source.how, source);
    if (!this.files.has(from)) this.addFolder(to, source);
    return true;
  }

  /** Whether anything is known about the archive. `folder` is where a relative name is. */
  unpack(step: FileStep & { kind: "unpack" }, archive: Stored | undefined, folders: readonly string[]): boolean {
    const source = step.how ? { how: step.how, trail: [originOf(step.from, folders)] } : archive;
    if (!source) return false;
    for (const folder of folders) {
      const members = step.members.filter((member) => member && !/[*?[]/.test(member));
      for (const member of members) this.set(inFolder(folder, member), source.how, source);
      if (step.members.length > 0) continue;
      this.addFolder(folder, source);
      for (const name of foldersNamed(step.from ?? "")) this.addFolder(inFolder(folder, name), source);
    }
    return true;
  }

  private addFolder(folder: string, source: Stored): void {
    if (this.fresh.has(folder) || !SHARED_FOLDER.test(folder)) this.folders.set(folder, movedOn(source, folder));
  }

  addFresh(name: string): void {
    this.fresh.add(`$${name}`);
  }

  isFresh(folder: string): boolean {
    return this.fresh.has(folder) || /^\/(?:var\/)?tmp\/[^/]/.test(folder);
  }

  addOwnFolder(folder: string): void {
    this.ownFolders.add(folder);
  }

  /** The script puts something of its own here. */
  addOwn(file: string, from = ""): void {
    if (this.folders.size === 0) return;
    // `cp -r . /opt/tool`: what is in the folder is no longer only the archive's.
    if (/^(?:\.|\*)$/.test(nameOf(from))) this.folders.delete(file);
    else this.own.add(file);
  }

  /** Forgets what a check is about. */
  clear(names: string | undefined): void {
    for (const known of [this.files, this.folders]) for (const [file, { trail }] of known) if (isNamed(names, trail)) known.delete(file);
  }

  /** Notes a check that the script does not wait for. */
  leaveUnheeded(names: string | undefined): void {
    // This only words the finding, so a script with thousands of checks gets the plain words.
    if ((this.noted += this.files.size + this.folders.size) > MAX_NOTED) return;
    for (const known of [this.files, this.folders]) for (const stored of known.values()) if (isNamed(names, stored.trail)) stored.isUnheeded = true;
  }

  /** `PATH="$D:$PATH"` */
  search(folders: string): void {
    for (const folder of folders.split(":")) if (folder && !/^\$\{?PATH\}?$/.test(folder)) this.searched.add(fileKey(folder).replace(/(.)\/$/, "$1"));
  }

  /** The stored file that a run starts, if it starts one. */
  startedBy(file: string, isCommand: boolean | undefined): Stored | undefined {
    if (!isCommand || file.includes("/")) return this.folders.has(file) ? this.files.get(file) : this.get(file);
    if (this.files.has(file)) return this.files.get(file);
    const stored = [...(this.programs.get(file) ?? [])].find((name) => this.files.has(name) && (PROGRAM_FOLDER.test(parentOf(name)) || this.searched.has(parentOf(name))));
    return stored === undefined ? undefined : this.files.get(stored);
  }
}

const movedOn = (source: Stored, name: string): Stored => ({ ...source, trail: [...source.trail.slice(0, MAX_TRAIL), name] });

/** What an archive is known by that comes through a pipe. */
const originOf = (name: string | undefined, folders: readonly string[]) => name || `| ${folders[0]}`;

function isNamed(names: string | undefined, trail: readonly string[]): boolean {
  return trail.some((name) => name !== "" && covers(names, name));
}

/** The working folder, as far as the commands say. */
class WorkingFolder {
  private base: string | undefined = "";
  private at: string | undefined = "";
  private readonly outer: (string | undefined)[] = [];

  apply(step: FileStep & { kind: "cd" | "start" | "group" }, to: string | undefined): void {
    if (step.kind === "start") this.at = this.base;
    else if (step.kind === "group") {
      if (step.isOpen) this.outer.push(this.at);
      else this.at = this.outer.pop();
    } else {
      this.at = to === undefined ? (step.isBase ? "" : undefined) : /^[/~$]/.test(to) ? resolved(to[0] === "/" ? "/" : "", to) : this.at === undefined ? undefined : resolved(this.at, to);
      if (step.isBase) this.base = this.at;
    }
  }

  /** The names a file can have: as written, and with the working folder. */
  namesOf(file: string): string[] {
    if (!this.at || /^[/~$]|^\w:/.test(file)) return [file];
    const full = resolved(this.at, file);
    return full === undefined || full === file ? [file] : [file, full];
  }

  /** Where something is unpacked. The working folder counts only when the script has just made it. */
  placesOf(folder: string, isFresh: (folder: string) => boolean): string[] {
    if (!/^\.?$/.test(folder)) return this.namesOf(folder);
    return this.at && isFresh(this.at) ? ["", this.at] : [""];
  }
}

/** Undefined when `..` leads out of what is known. */
function resolved(folder: string, file: string): string | undefined {
  const parts = folder.split("/").filter(Boolean);
  for (const part of file.split("/")) {
    if (part === "" || part === ".") continue;
    if (part !== "..") parts.push(part);
    else if (parts.pop() === undefined) return undefined;
  }
  return parts.length > 60 ? undefined : (folder[0] === "/" ? "/" : "") + parts.join("/");
}

export interface StoredRun {
  /** Which of the given texts runs the file. */
  at: number;
  how: Hidden;
  /** It is checked, but the script goes on when the check fails. */
  isUnheeded: boolean;
}

/**
 * Files that these commands, in this order, store unseen and later run without
 * a check in between; each download counts once, however often it is run after
 * that. Where a failing command does not end the script, a check counts only
 * when something is made of its result.
 */
export function storedRuns(texts: readonly string[], stopsOnError = true): StoredRun[] {
  const stored = new StoredFiles();
  const folder = new WorkingFolder();
  const hashed = new Set<string>();
  const values = new Map<string, string>();
  // `F=/tmp/a.sh; curl -o $F ...; sh /tmp/a.sh`
  const settled = (text: string) => fileKey(text.replace(/\$(\w+)/g, (whole, name: string) => values.get(name) ?? whole).slice(0, MAX_LENGTH));
  const known = (file: string) => folder.namesOf(settled(file)).map((name) => stored.get(name)).find((found) => found !== undefined);
  // `WORKDIR /src`, `ADD ... a.sh`, `RUN sh /src/a.sh`
  const alsoInFolder = (file: string) => folder.namesOf(file).slice(1).forEach((name) => stored.copy(file, name));
  const found: StoredRun[] = [];
  const reported = new Set<string>();
  texts.forEach((text, at) => {
    for (const step of fileSteps(text)) {
      if (step.kind === "store") {
        const file = settled(step.file);
        stored.set(file, step.how);
        alsoInFolder(file);
        reported.delete(file);
      } else if (step.kind === "copy") {
        const to = settled(step.to);
        if (folder.namesOf(settled(step.from)).some((from) => stored.copy(from, to))) alsoInFolder(to);
        else stored.addOwn(to, step.from);
      } else if (step.kind === "unpack") {
        const places = folder.placesOf(settled(step.to).replace(/(.)\/$/, "$1"), (name) => stored.isFresh(name));
        const archive = step.from === undefined || step.how ? undefined : known(step.from);
        if (step.how) reported.delete(originOf(step.from && settled(step.from), places));
        stored.unpack({ ...step, from: step.from && settled(step.from), members: step.members.map(settled) }, archive, places);
      } else if (step.kind === "own") {
        for (const file of folder.namesOf(settled(step.file)))
          if (step.isFolder) stored.addOwnFolder(file);
          else stored.addOwn(file);
      }
      else if (step.kind === "cd" || step.kind === "start" || step.kind === "group") folder.apply(step, step.kind === "cd" && step.to !== undefined ? settled(step.to) : undefined);
      else if (step.kind === "name") {
        // A name that changes is not the file it was before.
        if (step.value === undefined) values.delete(step.name);
        else values.set(step.name, settled(step.value));
        if (step.isTemporary) stored.addFresh(step.name);
      } else if (step.kind === "path") stored.search(settled(step.folders));
      else if (step.kind === "hash") hashed.add(settled(step.names));
      else if (step.kind === "run") {
        const file = settled(step.file);
        const started = stored.startedBy(file, step.isCommand) ?? (step.isCommand ? undefined : folder.namesOf(file).slice(1).map((name) => stored.startedBy(name, false))[0]);
        if (started === undefined || reported.has(started.trail[0])) continue;
        reported.add(started.trail[0]);
        found.push({ at, how: started.how, isUnheeded: started.isUnheeded === true });
      } else {
        const isHeeded = !step.isIgnored && (stopsOnError || !step.isLoose);
        const checked = step.kind === "compare" ? [...hashed] : [step.names === undefined ? undefined : settled(step.names)];
        for (const names of checked) if (isHeeded) stored.clear(names); else stored.leaveUnheeded(names);
        if (isHeeded && step.kind === "compare") hashed.clear();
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
  const moves: (FileStep & { kind: "copy" | "unpack" })[] = [];
  const checks: (string | undefined)[] = [];
  for (const { step } of steps) {
    if (step.kind === "store") stored.set(step.file, step.how);
    else if ((step.kind === "copy" || step.kind === "unpack") && moves.length < 400) moves.push(step);
    else if (step.kind === "check" && !step.isIgnored) checks.push(step.names);
    else if (step.kind === "path") stored.search(step.folders);
  }
  // A file that is moved is the same code under another name, and so is what comes out of an archive.
  const done = new Set<FileStep>();
  for (let changed = true; changed; ) {
    changed = false;
    for (const step of moves) {
      if (done.has(step)) continue;
      const isKnown = step.kind === "copy" ? stored.has(step.to) || stored.copy(step.from, step.to) : stored.unpack(step, step.from === undefined ? undefined : stored.get(step.from), [step.to.replace(/(.)\/$/, "$1")]);
      if (isKnown) done.add(step);
      changed ||= isKnown;
    }
  }
  if (stored.isEmpty) return [];
  // Which came last, the archive or what the code writes there itself, is not known.
  for (const { step } of steps)
    if (step.kind === "own")
      if (step.isFolder) stored.addOwnFolder(step.file);
      else stored.addOwn(step.file);
  const found = new Map<At, Hidden>();
  for (const { at, step } of steps) {
    if (step.kind !== "run" || found.has(at)) continue;
    const started = stored.startedBy(step.file, step.isCommand);
    if (started !== undefined && !started.trail.some(isChecked) && !checks.some((names) => isNamed(names, started.trail))) found.set(at, started.how);
  }
  return [...found].map(([at, how]) => ({ at, how }));
}
