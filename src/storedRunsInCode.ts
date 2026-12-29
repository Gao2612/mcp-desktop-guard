import ts from "typescript";
import { visitAst } from "./ast.js";
import { constantTexts } from "./constantCommand.js";
import { originOfCall } from "./dynamicCode.js";
import { blockDeclaring, lookupBinding, ownerOfThis, resolveCallee, unwrap, valuesOfParameter } from "./moduleCalls.js";
import { functionNamed, mentions, writtenNames } from "./settledCommand.js";
import { PythonAstHit } from "./pythonAst.js";
import { EXEC, SPAWN } from "./shellCalls.js";
import { FileStep, Hidden, fileKey, fileSteps, hiddenRuns, movedTo } from "./storedCode.js";

export interface HiddenRun {
  node: ts.Node;
  how: Hidden;
}

const FS = String.raw`(?:fs|fs\/promises|fs-extra|graceful-fs|unresolved\.(?:fs|fsp|fsPromises|fse))\.(?:promises\.)?`;
const WRITE = new RegExp(String.raw`^(?:${FS}(?:writeFile|appendFile|outputFile)(?:Sync)?|(?:unresolved\.)?Bun\.write|write-file-atomic(?:\.sync)?)$`);
const WRITE_OPEN = new RegExp(String.raw`^${FS}write(?:Sync)?$`);
const WRITE_STREAM = new RegExp(String.raw`^${FS}createWriteStream$`);
const MOVE = new RegExp(String.raw`^${FS}(?:rename|copyFile|move|copy)(?:Sync)?$`);
/** `tar.x({ file, cwd })`, `extract(zip, { dir })`, `decompress(file, dir)`, and streams such as `tar.x({ cwd })`. */
const UNPACK = /^(?:tar\.(?:x|extract|Extract)(?:Sync)?|tar-(?:fs|stream)\.extract|extract-zip|decompress(?:-\w+)?|unzip(?:per|-stream)\.Extract)$/;
const UNPACK_ALL = /^extractAllTo(?:Async)?$/;
const START = /^(?:child_process\.fork|(?:unresolved\.)?(?:execa(?:\.\w+)?|execaSync|Bun\.spawn(?:Sync)?)|worker_threads\.Worker)$/;
const PATH_JOIN = /^(?:unresolved\.)?(?:path(?:\.(?:posix|win32))?\.)?(?:join|resolve)$/;
const SAME_FILE = /^(?:unresolved\.)?(?:(?:path\.(?:posix\.|win32\.)?)?normalize|String|JSON\.stringify|shellescape|quote|(?:url\.)?(?:pathToFileURL|fileURLToPath))$/;
const HASH_CALL = /^(?:unresolved\.)?(?:crypto\.(?:createHash|createVerify|verify|timingSafeEqual|hash|(?:webcrypto\.)?subtle\.(?:digest|verify))|(?:globalThis\.)?crypto\.subtle\.(?:digest|verify)|createHash|createVerify)$/;
/** Functions from other modules that say they check what they are given. */
const CHECKER = /(?:verif|check|validat|assert)\w*(?:sha|hash|sum|integrity|digest|signature)|(?:sha\d*|hash|checksum|integrity|digest|signature)\w*(?:verif|check|valid|match)|^ssri\.check/i;
const STOPS = /^(?:process\.exit|\w*(?:reject|abort|die|fail|bail)\w*|cb|callback|done|next)$/i;

/** Whether data is decoded or downloaded, and every call it went through. */
interface Flow {
  how?: Hidden;
  calls: Set<ts.Node>;
}

const MAX_TEXTS = 200;
const MAX_LENGTH = 20_000;
/** For one call that writes or starts something; names built from names fan out. */
const MAX_STEPS = 4000;
const MAX_DEPTH = 60;

/**
 * Files that code writes with decoded or downloaded text and then starts, each
 * at the place that starts it. Paths are compared as they are put together, so
 * that `join(dir, "a.sh")` and `` `${dir}/a.sh` `` are the same file; which of
 * the two happens first is not worked out.
 */
export function collectHiddenRuns(ast: ts.SourceFile): HiddenRun[] {
  let known = runsByFile.get(ast);
  if (!known) runsByFile.set(ast, (known = findHiddenRuns(ast)));
  return known;
}
const runsByFile = new WeakMap<ts.SourceFile, HiddenRun[]>();

function findHiddenRuns(ast: ts.SourceFile): HiddenRun[] {
  if (!/\b(?:write|append|output)File|createWriteStream|\bwrite(?:Sync)?\s*\(|write-file-atomic|\b(?:curl|wget|base64)\b|\bextract|\btar\b/i.test(ast.text)) return [];
  const reader = new Reader(ast);
  const steps: { at: ts.Node; step: FileStep }[] = [];
  const add = (node: ts.Node, step: FileStep) => void steps.push({ at: node, step });
  const flows = new Map<string, Flow[]>();
  const store = (node: ts.Node, path: ts.Expression, flow: Flow, isAdded = false) => {
    if (!flow.how && !isAdded) for (const file of reader.textsOf(path).map(fileKey)) add(node, { kind: "own", file });
    if (!flow.how) return;
    for (const file of reader.textsOf(path).map(fileKey)) {
      add(node, { kind: "store", file, how: flow.how });
      flows.set(file, [...(flows.get(file) ?? []), flow]);
    }
  };
  /** `archive` is a path, or undefined when `flow` says where the bytes come from. */
  const unpack = (node: ts.Node, archive: ts.Expression | undefined, flow: Flow | undefined, folder: ts.Expression | undefined) => {
    const folders = (folder ? reader.textsOf(folder) : [""]).map(fileKey);
    for (const from of archive ? reader.textsOf(archive).map(fileKey) : []) for (const to of folders) add(node, { kind: "unpack", from, to, members: [] });
    if (!flow?.how) return;
    for (const to of folders) {
      add(node, { kind: "unpack", how: flow.how, to, members: [] });
      flows.set(to, [...(flows.get(to) ?? []), flow]);
    }
  };
  visitAst(ast, (node) => {
    if (ts.isNewExpression(node) && /(?:^|\.)Worker$/.test(node.expression.getText(ast)) && node.arguments?.[0])
      for (const file of reader.textsOf(node.arguments[0])) add(node, { kind: "run", file: fileKey(file) });
    if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
    const [first, second] = node.arguments;
    const isLoad = node.expression.kind === ts.SyntaxKind.ImportKeyword || node.expression.getText(ast) === "require";
    if (isLoad) {
      if (!ts.isStringLiteralLike(first) || /^[./]/.test(first.text)) for (const file of reader.textsOf(first)) add(node, { kind: "run", file: fileKey(file) });
      return;
    }
    reader.startAfresh();
    const target = resolveCallee(ast, node) ?? "";
    if (WRITE.test(target) && second) {
      for (const [path, data] of reader.writtenBy(first, second)) store(node, path, reader.flowOf([data]), /append/i.test(target));
    } else if (WRITE_OPEN.test(target) && second) {
      const path = reader.openedBy(first);
      if (path) store(node, path, reader.flowOf([second]), true);
    } else if (WRITE_STREAM.test(target)) {
      store(node, first, reader.flowOf(reader.sentInto(node)), true);
    } else if (MOVE.test(target) && second) {
      for (const from of reader.textsOf(first)) for (const place of reader.textsOf(second)) for (const to of movedTo(from, place)) add(node, { kind: "copy", from: fileKey(from), to });
    } else if (UNPACK.test(target)) {
      const options = reader.optionsOf(node, /^tar\.|\.Extract$/.test(target) ? 0 : 1);
      const isStream = /^tar-|\.Extract$/.test(target) || (target.startsWith("tar.") && !options("file", "f"));
      if (isStream) unpack(node, undefined, reader.flowOf(reader.sentInto(node)), options("cwd", "C", "path") ?? (target.startsWith("tar-") ? first : undefined));
      else if (target.startsWith("tar.")) unpack(node, options("file", "f"), undefined, options("cwd", "C"));
      else unpack(node, first, reader.flowOf([first]), options("dir") ?? second);
    } else if (ts.isPropertyAccessExpression(node.expression) && UNPACK_ALL.test(node.expression.name.text)) {
      const archive = reader.madeFrom(node.expression.expression);
      if (archive) unpack(node, archive, reader.flowOf([archive]), first);
    } else if (EXEC.test(target) || SPAWN.test(target) || START.test(target)) {
      for (const command of reader.commandsOf(node, EXEC.test(target))) for (const step of fileSteps(command)) add(node, step);
      if (target === "child_process.fork") for (const file of reader.textsOf(first)) add(node, { kind: "run", file: fileKey(file) });
    }
  });

  let checked: Checked | undefined;
  return hiddenRuns(steps, (file) => isChecked(file, flows.get(file) ?? [], (checked ??= reader.checkedFiles()))).map(({ at, how }) => ({ node: at, how }));
}

/** The same for Python, from what its own parser reports. Lines count from zero. */
export function hiddenPythonRuns(hits: readonly PythonAstHit[]): { line: number; how: Hidden }[] {
  const steps: { at: number; step: FileStep }[] = [];
  const checked = new Set<string>();
  for (const { kind, line, detail, texts = [] } of hits) {
    const add = (step: FileStep) => void steps.push({ at: line - 1, step });
    if (kind === "store") for (const text of texts) add({ kind: "store", file: fileKey(text), how: detail === "decoded" ? "decoded" : "downloaded" });
    else if (kind === "move") for (const to of movedTo(texts[0], texts[1])) add({ kind: "copy", from: fileKey(texts[0]), to });
    else if (kind === "own") for (const text of texts) add({ kind: "own", file: fileKey(text) });
    else if (kind === "unpack") {
      const [from, to, ...members] = texts.map(fileKey);
      add({ kind: "unpack", from: detail ? undefined : from, how: detail === "downloaded" || detail === "decoded" ? detail : undefined, to, members });
    } else if (kind === "start") for (const text of texts) fileSteps(text).forEach(add);
    else if (kind === "checked") for (const text of texts) checked.add(fileKey(text));
  }
  return hiddenRuns(steps, (file) => checked.has(file)).map(({ at, how }) => ({ line: at, how }));
}

interface Uses {
  fed: ts.Node[];
  given: ts.Node[];
}

/** Files and data whose hash or signature decides whether the code goes on. */
interface Checked {
  files: Set<string>;
  calls: Set<ts.Node>;
}

function isChecked(file: string, flows: readonly Flow[], checked: Checked): boolean {
  return checked.files.has(file) || (flows.length > 0 && flows.every((flow) => [...flow.calls].some((call) => checked.calls.has(call))));
}

/** Works out what expressions stand for, without going round in circles. */
class Reader {
  private readonly texts = new Map<ts.Node, string[]>();
  private readonly sources = new Map<ts.Node, ts.Node[]>();
  private readonly uses = new Map<ts.Node, Uses>();
  private readonly asking = new Set<ts.Node>();
  private steps = 0;

  constructor(private readonly ast: ts.SourceFile) {}

  /** Each call that is looked at gets the same patience, however many came before it. */
  startAfresh(): void {
    this.steps = 0;
  }

  /** The ways a text can read, with a mark such as `⟦dir@12⟧` for each part that the source does not settle. */
  textsOf(expr: ts.Expression): string[] {
    const inner = unwrap(expr);
    const known = this.texts.get(inner);
    if (known) return known;
    if (this.asking.has(inner) || this.asking.size > MAX_DEPTH || ++this.steps > MAX_STEPS) return [mark(inner)];
    this.asking.add(inner);
    const found = [...new Set(this.readTexts(inner))].slice(0, MAX_TEXTS);
    this.asking.delete(inner);
    this.texts.set(inner, found);
    return found;
  }

  private readTexts(inner: ts.Expression): string[] {
    const fixed = constantTexts(this.ast, inner);
    if (fixed) return fixed;
    if (ts.isIdentifier(inner)) return this.nameTexts(inner);
    if (ts.isTemplateExpression(inner))
      return inner.templateSpans.reduce((texts, span) => join(join(texts, this.textsOf(span.expression)), [span.literal.text]), [inner.head.text]);
    if (ts.isConditionalExpression(inner)) return [...this.textsOf(inner.whenTrue), ...this.textsOf(inner.whenFalse)];
    if (ts.isBinaryExpression(inner)) {
      const kind = inner.operatorToken.kind;
      if (kind === ts.SyntaxKind.PlusToken) {
        const pieces: ts.Expression[] = [];
        let left: ts.Expression = inner;
        for (; ts.isBinaryExpression(left) && left.operatorToken.kind === ts.SyntaxKind.PlusToken; left = left.left) pieces.push(left.right);
        return pieces.reverse().reduce((texts, piece) => join(texts, this.textsOf(piece)), this.textsOf(left));
      }
      if (kind === ts.SyntaxKind.BarBarToken || kind === ts.SyntaxKind.QuestionQuestionToken) return [...this.textsOf(inner.left), ...this.textsOf(inner.right)];
    }
    if (ts.isPropertyAccessExpression(inner)) {
      const owner = unwrap(inner.expression);
      if (owner.kind === ts.SyntaxKind.ThisKeyword) return [`⟦this@${ownerOfThis(owner)?.pos ?? 0}.${inner.name.text}⟧`];
      // `pathToFileURL(file).href`, `file.toString()`
      if (/^(?:href|pathname)$/.test(inner.name.text)) return this.textsOf(owner);
      return this.textsOf(owner).map((text) => `${text}.${inner.name.text}`);
    }
    if (ts.isCallExpression(inner) || ts.isNewExpression(inner)) return this.callTexts(inner);
    return [mark(inner)];
  }

  private callTexts(call: ts.CallExpression | ts.NewExpression): string[] {
    const args = call.arguments ?? ts.factory.createNodeArray<ts.Expression>();
    const callee = unwrap(call.expression);
    const target = ts.isCallExpression(call) ? (resolveCallee(this.ast, call) ?? callee.getText(this.ast)) : "";
    if (PATH_JOIN.test(target) && args.length > 0)
      return args.map((arg) => this.textsOf(arg)).reduce((texts, next) => join(join(texts, ["/"]), next));
    if (SAME_FILE.test(target) && args.length > 0) return this.textsOf(args[0]);
    if (ts.isPropertyAccessExpression(callee) && /^(?:toString|trim|replace|replaceAll)$/.test(callee.name.text)) return this.textsOf(callee.expression);
    // `binaryPath()` stands for the same file each time, when this file declares it or it takes nothing.
    if (ts.isCallExpression(call) && ts.isIdentifier(callee) && this.functionOf(callee))
      return [`⟦${callee.text}(${args.map((arg) => this.textsOf(arg)[0]).join()})⟧`];
    if (/(?:^|\.)(?:homedir|tmpdir|cwd|getPath|getAppPath)$/.test(target)) return [`⟦${callee.getText(this.ast)}(${args.map((arg) => this.textsOf(arg)[0]).join()})⟧`];
    return [mark(call)];
  }

  private nameTexts(name: ts.Identifier): string[] {
    const block = blockDeclaring(name);
    if (block) return [`⟦${name.text}@${block.pos}⟧`];
    const binding = lookupBinding(name, name.text);
    if (binding === undefined) return [`⟦${name.text}⟧`];
    if (binding === "parameter") {
      const given = valuesOfParameter(name).slice(0, MAX_TEXTS);
      const own = `⟦${name.text}@${scopeOf(name)}⟧`;
      return [own, ...given.flatMap(({ value, path }) => this.memberOf(value, path).flatMap((found) => this.textsOf(found)))];
    }
    const own = `⟦${name.text}@${binding.pos}⟧`;
    if (!binding.initializer || !ts.isIdentifier(binding.name) || writtenNames(this.ast).has(name.text)) return [own];
    return this.textsOf(binding.initializer);
  }

  /** `value.a.b`, where the object is written out. */
  private memberOf(value: ts.Expression, path: readonly string[]): ts.Expression[] {
    let inner: ts.Expression | undefined = value;
    for (const key of path) {
      const literal: ts.Expression | undefined = inner && this.initializerOf(unwrap(inner));
      if (!literal || !ts.isObjectLiteralExpression(literal)) return [];
      const property: ts.ObjectLiteralElementLike | undefined = literal.properties.find((entry) => entry.name && ts.isIdentifier(entry.name) && entry.name.text === key);
      inner = property && ts.isPropertyAssignment(property) ? property.initializer : property && ts.isShorthandPropertyAssignment(property) ? property.name : undefined;
    }
    return inner ? [inner] : [];
  }

  /** Looks up options of a call by any of their names. */
  optionsOf(call: ts.CallExpression, at: number): (...names: string[]) => ts.Expression | undefined {
    const given = call.arguments[at];
    return (...names) => (given ? names.flatMap((name) => this.memberOf(given, [name]))[0] : undefined);
  }

  /** `file` of `new AdmZip(file)`, also when that has a name. */
  madeFrom(expr: ts.Expression): ts.Expression | undefined {
    const made = this.initializerOf(unwrap(expr));
    return ts.isNewExpression(made) && /zip/i.test(made.expression.getText(this.ast)) ? made.arguments?.[0] : undefined;
  }

  private initializerOf(expr: ts.Expression): ts.Expression {
    if (!ts.isIdentifier(expr)) return expr;
    const binding = lookupBinding(expr, expr.text);
    return binding && binding !== "parameter" && binding.initializer && ts.isIdentifier(binding.name) ? unwrap(binding.initializer) : expr;
  }

  /** The command lines a call can start. */
  commandsOf(call: ts.CallExpression, isText: boolean): string[] {
    const [first, second] = call.arguments;
    if (isText) return this.textsOf(first);
    const list = unwrap(first);
    let words = ts.isArrayLiteralExpression(list) ? [...list.elements] : [first];
    const args = second && this.initializerOf(unwrap(second));
    if (args && ts.isArrayLiteralExpression(args)) words = [...words, ...args.elements];
    // `spawn("curl -o a.sh ... && sh a.sh", { shell: true })`
    const program = this.textsOf(words[0]);
    if (words.length === 1 && !program.some((text) => /[\\/]/.test(text.split(" ")[0]))) return program;
    return words.map((word) => this.textsOf(ts.isSpreadElement(word) ? word.expression : word).map(quoted)).reduce((texts, next) => join(join(texts, [" "]), next));
  }

  /**
   * Where text or bytes come from, also when they reach a callback or are
   * collected piece by piece. Without `intoFunctions`, a call of a function of
   * this file is where they come from, not what that function does.
   */
  flowOf(roots: readonly ts.Node[], intoFunctions = true): Flow {
    const flow: Flow = { calls: new Set() };
    const seen = new Set<ts.Node>();
    const pending = [...roots];
    for (let node = pending.pop(); node; node = pending.pop()) {
      if (seen.has(node) || ts.isFunctionLike(node) || seen.size > 500 || ++this.steps > MAX_STEPS) continue;
      seen.add(node);
      if (ts.isIdentifier(node)) pending.push(...this.sourcesOf(node));
      else if (ts.isCallExpression(node)) {
        flow.calls.add(node);
        const how = originOfCall(this.ast, node);
        const made = ts.isIdentifier(node.expression) ? this.functionOf(node.expression) : undefined;
        flow.how ??= how;
        // The address of a request is not what comes back from it.
        if (how) continue;
        if (made) pending.push(...(intoFunctions ? returnedBy(made) : []));
        else {
          pending.push(...node.arguments);
          if (ts.isPropertyAccessExpression(node.expression)) pending.push(node.expression.expression);
        }
      } else if (ts.isPropertyAccessExpression(node)) pending.push(node.expression);
      else ts.forEachChild(node, (child) => void pending.push(child));
    }
    return flow;
  }

  private sourcesOf(name: ts.Identifier): ts.Node[] {
    const binding = lookupBinding(name, name.text);
    if (binding === "parameter") {
      const given = valuesOfParameter(name).map(({ value }) => value);
      const made = ts.findAncestor(name, (node): node is ts.SignatureDeclaration => ts.isFunctionLike(node) && node.parameters.some((parameter) => declares(parameter.name, name.text)));
      const call = made?.parent;
      // `get(url, (res) => ...)`, `load().then((data) => ...)`, `res.on("data", (chunk) => ...)`
      return made && call && ts.isCallExpression(call) && call.arguments.includes(made as unknown as ts.Expression) ? [...given, withoutCallbacks(call)] : given;
    }
    if (!binding) return [];
    const known = this.sources.get(binding);
    if (known) return known;
    const added = mentions(this.ast, name.text).flatMap((other): ts.Node[] => {
      const { parent } = other;
      if (ts.isBinaryExpression(parent) && parent.left === other && /=$/.test(parent.operatorToken.getText(this.ast)) && !/^[!=]=/.test(parent.operatorToken.getText(this.ast))) return [parent.right];
      const isPush = ts.isPropertyAccessExpression(parent) && parent.expression === other && /^(?:push|concat)$/.test(parent.name.text);
      return isPush && ts.isCallExpression(parent.parent) ? [...parent.parent.arguments] : [];
    });
    const loop = ts.isVariableDeclarationList(binding.parent) && ts.isForOfStatement(binding.parent.parent) ? [binding.parent.parent.expression] : [];
    const found = [...(binding.initializer ? [binding.initializer] : []), ...loop, ...added];
    this.sources.set(binding, found);
    return found;
  }

  /** Which data goes to which path. A helper that is called with both writes each path its own data. */
  writtenBy(path: ts.Expression, data: ts.Expression): [ts.Expression, ts.Expression][] {
    const [file, text] = [unwrap(path), unwrap(data)];
    if (!ts.isIdentifier(file) || !ts.isIdentifier(text) || !isParameter(file) || !isParameter(text) || scopeOf(file) !== scopeOf(text)) return [[path, data]];
    const [files, texts] = [valuesOfParameter(file), valuesOfParameter(text)];
    if (files.length === 0 || files.length !== texts.length || [...files, ...texts].some((given) => given.path.length > 0)) return [[path, data]];
    return files.map((given, at) => [given.value, texts[at].value]);
  }

  /** The path of a file descriptor: `const fd = fs.openSync(path, "w")`. */
  openedBy(descriptor: ts.Expression): ts.Expression | undefined {
    const opened = this.initializerOf(unwrap(descriptor));
    return ts.isCallExpression(opened) && /\.open(?:Sync)?$/.test(resolveCallee(this.ast, opened) ?? "") ? opened.arguments[0] : undefined;
  }

  /** What is piped or written into the stream that a `createWriteStream` call makes. */
  sentInto(call: ts.CallExpression): ts.Node[] {
    const sent: ts.Node[] = [];
    const outside = outermost(call);
    const uses: ts.Node[] = [outside];
    if (ts.isVariableDeclaration(outside.parent) && ts.isIdentifier(outside.parent.name)) {
      const variable = outside.parent;
      uses.push(...mentions(this.ast, outside.parent.name.text).filter((other) => lookupBinding(other, other.text) === variable));
    }
    for (const use of uses) {
      const { parent } = use;
      if (ts.isCallExpression(parent) && parent.arguments.includes(use as ts.Expression)) {
        // `body.pipe(file)`, `pipeline(body, unzip, file)`
        if (ts.isPropertyAccessExpression(parent.expression) && /^(?:pipe|pipeTo)$/.test(parent.expression.name.text)) sent.push(parent.expression.expression);
        else if (/(?:^|\.)(?:pipeline|pump|finished|pipelineAsync|streamPipeline)$/i.test(parent.expression.getText(this.ast))) sent.push(...parent.arguments.slice(0, parent.arguments.indexOf(use as ts.Expression)));
      } else if (ts.isPropertyAccessExpression(parent) && /^(?:write|end)$/.test(parent.name.text) && ts.isCallExpression(parent.parent)) sent.push(...parent.parent.arguments);
    }
    return sent;
  }

  checkedFiles(): Checked {
    const checked: Checked = { files: new Set(), calls: new Set() };
    const noted = new Set<ts.Node>();
    const note = (nodes: readonly ts.Node[]) => {
      for (const node of nodes) {
        if (noted.has(node)) continue;
        noted.add(node);
        if (!ts.isIdentifier(node) && !ts.isPropertyAccessExpression(node) && !ts.isStringLiteralLike(node) && !ts.isCallExpression(node)) continue;
        for (const text of this.textsOf(node)) checked.files.add(fileKey(text));
        for (const call of this.flowOf([node], false).calls) checked.calls.add(call);
      }
    };
    visitAst(this.ast, (node) => {
      if (ts.isCallExpression(node)) {
        const target = resolveCallee(this.ast, node) ?? "";
        if (CHECKER.test(target.split(".").slice(-2).join(".")) && !target.startsWith("unresolved.") && !(ts.isIdentifier(node.expression) && this.functionOf(node.expression))) note(node.arguments);
        return;
      }
      if (!ts.isIfStatement(node) || !this.isReached(node) || !(stops(node.thenStatement) || (node.elseStatement && stops(node.elseStatement)))) return;
      this.startAfresh();
      const hashed = this.hashedIn(node.expression);
      if (hashed) note(hashed);
    });
    return checked;
  }

  /** Not inside a function that has a name nobody uses. */
  private isReached(node: ts.Node): boolean {
    const made = ts.findAncestor(node, (around) => ts.isFunctionDeclaration(around) || ((ts.isArrowFunction(around) || ts.isFunctionExpression(around)) && ts.isVariableDeclaration(around.parent)));
    if (!made) return true;
    const name = ts.isFunctionDeclaration(made) ? made.name : (made.parent as ts.VariableDeclaration).name;
    return !name || !ts.isIdentifier(name) || mentions(this.ast, name.text).length > 1 || isExported(made);
  }

  /** What is hashed to answer a condition, or undefined when nothing is. */
  private hashedIn(condition: ts.Expression): ts.Node[] | undefined {
    const seen = new Set<ts.Node>();
    const hashed: ts.Node[] = [];
    let isHashed = false;
    const pending: ts.Node[] = [condition];
    for (let node = pending.pop(); node && seen.size < 600; node = pending.pop()) {
      if (seen.has(node)) continue;
      seen.add(node);
      if (ts.isCallExpression(node)) {
        if (HASH_CALL.test(resolveCallee(this.ast, node) ?? node.expression.getText(this.ast))) {
          isHashed = true;
          hashed.push(...node.arguments);
        }
        const made = ts.isIdentifier(node.expression) ? this.functionOf(node.expression) : undefined;
        if (made?.body) pending.push(made.body);
        if (made) hashed.push(...node.arguments);
        // `hash.update(data)`, `file.pipe(hash)`
        if (ts.isPropertyAccessExpression(node.expression) && /^(?:update|pipe)$/.test(node.expression.name.text)) hashed.push(...node.arguments, node.expression.expression);
      }
      if (ts.isIdentifier(node)) {
        const binding = lookupBinding(node, node.text);
        if (!binding || binding === "parameter") continue;
        const { fed, given } = this.usesOf(binding, node.text);
        hashed.push(...fed);
        pending.push(...given);
        continue;
      }
      ts.forEachChild(node, (child) => void pending.push(child));
    }
    if (!isHashed) return undefined;
    return hashed.flatMap((node) => descendants(node));
  }

  /** What a name is given, and, where it stands for a hash, what is fed into it. */
  private usesOf(binding: ts.VariableDeclaration, name: string): Uses {
    const known = this.uses.get(binding);
    if (known) return known;
    const found: Uses = { fed: [], given: binding.initializer ? [binding.initializer] : [] };
    for (const other of mentions(this.ast, name)) {
      const { parent } = other;
      if (lookupBinding(other, name) !== binding) continue;
      if (ts.isPropertyAccessExpression(parent) && parent.name.text === "update" && ts.isCallExpression(parent.parent)) found.fed.push(...parent.parent.arguments);
      if (ts.isCallExpression(parent) && ts.isPropertyAccessExpression(parent.expression) && parent.expression.name.text === "pipe") found.fed.push(parent.expression.expression);
      if (ts.isBinaryExpression(parent) && parent.left === other && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) found.given.push(parent.right);
    }
    this.uses.set(binding, found);
    return found;
  }

  private functionOf(name: ts.Identifier): ts.FunctionLikeDeclaration | undefined {
    const binding = lookupBinding(name, name.text);
    if (binding && binding !== "parameter") {
      const value = binding.initializer && unwrap(binding.initializer);
      return value && (ts.isArrowFunction(value) || ts.isFunctionExpression(value)) ? value : undefined;
    }
    return binding === undefined ? functionNamed(this.ast, name) : undefined;
  }
}

function isExported(made: ts.Node): boolean {
  const statement = ts.findAncestor(made, ts.isStatement);
  return statement !== undefined && ts.canHaveModifiers(statement) && ts.getModifiers(statement)?.some(({ kind }) => kind === ts.SyntaxKind.ExportKeyword) === true;
}

function mark(node: ts.Node): string {
  return `⟦@${node.pos}⟧`;
}

function quoted(text: string): string {
  return /^[\w./:=@%+,⟦⟧-]+$/.test(text) ? text : `"${text.replace(/["\\$`]/g, "\\$&")}"`;
}

function join(starts: string[], ends: string[]): string[] {
  return starts.flatMap((start) => ends.map((end) => `${start}${end}`.slice(0, MAX_LENGTH))).slice(0, MAX_TEXTS);
}

function isParameter(name: ts.Identifier): boolean {
  return lookupBinding(name, name.text) === "parameter" && !blockDeclaring(name);
}

/** Where the function begins that declares a parameter. */
function scopeOf(name: ts.Identifier): number {
  return ts.findAncestor(name, (node) => ts.isFunctionLike(node) && node.parameters.some((parameter) => declares(parameter.name, name.text)))?.pos ?? 0;
}

function declares(binding: ts.BindingName, name: string): boolean {
  if (ts.isIdentifier(binding)) return binding.text === name;
  return binding.elements.some((element) => ts.isBindingElement(element) && declares(element.name, name));
}

function outermost(node: ts.Node): ts.Node {
  let around = node;
  while (ts.isParenthesizedExpression(around.parent) || ts.isAwaitExpression(around.parent) || ts.isAsExpression(around.parent)) around = around.parent;
  return around;
}

/** What a call gives its callback: the call without the functions handed to it. */
function withoutCallbacks(call: ts.CallExpression): ts.Node {
  return ts.isPropertyAccessExpression(call.expression) && /^(?:then|on|once|map|forEach|pipe)$/.test(call.expression.name.text) ? call.expression.expression : call;
}

function returnedBy(made: ts.FunctionLikeDeclaration): ts.Node[] {
  if (!made.body) return [];
  if (!ts.isBlock(made.body)) return [made.body];
  const found: ts.Node[] = [];
  const pending: ts.Node[] = [made.body];
  for (let node = pending.pop(); node; node = pending.pop()) {
    if (ts.isReturnStatement(node) && node.expression) found.push(node.expression);
    ts.forEachChild(node, (child) => void (ts.isFunctionLike(child) || pending.push(child)));
  }
  return found;
}

function descendants(root: ts.Node): ts.Node[] {
  const found: ts.Node[] = [];
  const pending = [root];
  for (let node = pending.pop(); node && found.length < 400; node = pending.pop()) {
    found.push(node);
    ts.forEachChild(node, (child) => void (ts.isFunctionLike(child) || pending.push(child)));
  }
  return found;
}

/** Whether a statement ends what is going on: it throws, returns, leaves the process or rejects. */
function stops(statement: ts.Statement): boolean {
  let found = false;
  const pending: ts.Node[] = [statement];
  for (let node = pending.pop(); node && !found; node = pending.pop()) {
    if (ts.isThrowStatement(node) || ts.isReturnStatement(node)) found = true;
    if (ts.isCallExpression(node) && STOPS.test(node.expression.getText())) found = true;
    ts.forEachChild(node, (child) => void (ts.isFunctionLike(child) || pending.push(child)));
  }
  return found;
}
