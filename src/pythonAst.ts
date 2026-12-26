import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import path from "node:path";

export interface PythonAstHit {
  kind: "shell" | "open" | "eval";
  line: number;
  column: number;
  detail: string;
  /** Decoding call whose output is executed, e.g. `b64decode`. */
  decoder?: string;
  /** The shell command, when the call writes it out in full and passes nothing else that could steer it. */
  command?: string;
}

const PY_AST_SCRIPT = `
import ast, json, sys

src = sys.stdin.buffer.read()
tree = ast.parse(src)

DECODERS = {
    "b64decode", "urlsafe_b64decode", "standard_b64decode", "b32decode", "b16decode", "b85decode", "a85decode",
    "decodebytes", "unhexlify", "a2b_base64", "a2b_hex", "fromhex", "decompress"
}
assigned = {}
for node in ast.walk(tree):
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name):
                assigned.setdefault(target.id, []).append(node.value)

def decoder_in(value, follow=True):
    """Name of a decoding call inside an expression, looking one assignment back."""
    for sub in ast.walk(value):
        if isinstance(sub, ast.Call):
            name = getattr(sub.func, "attr", getattr(sub.func, "id", ""))
            if name in DECODERS:
                return name
        elif follow and isinstance(sub, ast.Name):
            for source in assigned.get(sub.id, []):
                found = decoder_in(source, False)
                if found:
                    return found
    return None

def constant_text(value):
    """Text of a literal, a concatenation of literals or a list of them; None if any part varies."""
    if isinstance(value, ast.Constant):
        return value.value if isinstance(value.value, str) else None
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
        parts, joiner = [constant_text(value.left), constant_text(value.right)], ""
    elif isinstance(value, (ast.List, ast.Tuple)):
        parts, joiner = [constant_text(item) for item in value.elts], " "
    else:
        return None
    return None if None in parts else joiner.join(parts)

NEUTRAL_OPTIONS = {"stdout", "stderr", "check", "capture_output", "text", "timeout", "encoding", "errors", "universal_newlines"}

def with_command(hit, call):
    """Records the command when it is fixed. cwd, env, executable and stdin can steer a fixed command."""
    fixed = all(kw.arg in NEUTRAL_OPTIONS or (kw.arg and isinstance(kw.value, ast.Constant)) for kw in call.keywords)
    text = constant_text(call.args[0]) if len(call.args) == 1 and fixed else None
    if text is not None:
        hit["command"] = text
    return hit

hits = []
for node in ast.walk(tree):
    if not isinstance(node, ast.Call):
        continue
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0) + 1
    func = node.func
    # Bare builtin evaluation calls only (never attribute calls like model.eval)
    if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
        hit = {"kind": "eval", "line": line, "column": col, "detail": f"bare Python builtin {func.id}()"}
        decoder = decoder_in(node.args[0]) if node.args else None
        if decoder:
            hit["decoder"] = decoder
        hits.append(hit)
    # Bare builtin open() with dynamic path (never opener.open() or urllib)
    elif isinstance(func, ast.Name) and func.id == "open" and node.args:
        arg0 = node.args[0]
        is_dynamic = isinstance(arg0, (ast.JoinedStr, ast.BinOp, ast.Call))
        if is_dynamic:
            hits.append({"kind": "open", "line": line, "column": col, "detail": "bare Python open() with dynamic path expression"})
    # os.system / os.popen / subprocess.*(shell=True)
    elif isinstance(func, ast.Attribute):
        owner = func.value.id if isinstance(func.value, ast.Name) else ""
        if owner == "os" and func.attr in ("system", "popen"):
            hits.append(with_command({"kind": "shell", "line": line, "column": col, "detail": f"os.{func.attr}() shell call"}, node))
        elif owner == "subprocess" and func.attr in ("run", "Popen", "call", "check_output", "check_call"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    hits.append(with_command({"kind": "shell", "line": line, "column": col, "detail": f"subprocess.{func.attr}(..., shell=True)"}, node))
print(json.dumps(hits))
`;

let detectedPythonBin: string | null | undefined;

/**
 * Runs a helper script. Isolated mode keeps the current directory and PYTHON*
 * variables out of it: the current directory is often the code being audited,
 * and `import ast` must never pick up a file from there.
 */
function runPython(bin: string, script: string, input: string): SpawnSyncReturns<string> {
  return spawnSync(bin, ["-I", "-c", script], {
    input,
    cwd: path.dirname(process.execPath),
    encoding: "utf8",
    timeout: 4000,
    maxBuffer: 8 * 1024 * 1024
  });
}

function getPythonBin(): string | null {
  if (detectedPythonBin !== undefined) return detectedPythonBin;
  for (const candidate of ["python3", "python"]) {
    const res = runPython(candidate, "import ast, json", "");
    if (res.status === 0) {
      detectedPythonBin = candidate;
      return candidate;
    }
  }
  detectedPythonBin = null;
  return null;
}

/**
 * Parses Python source via Python's built-in `ast` module when available.
 * Returns `undefined` if Python is unavailable or cannot parse the file, so callers fall back to
 * text heuristics instead of taking a file nobody could read for a clean one.
 */
export function inspectPythonAst(content: string): PythonAstHit[] | undefined {
  const py = getPythonBin();
  if (!py) return undefined;
  const res = runPython(py, PY_AST_SCRIPT, content);
  if (res.status !== 0 || !res.stdout) return undefined;
  try {
    const parsed = JSON.parse(res.stdout) as PythonAstHit[];
    if (!Array.isArray(parsed)) return undefined;
    // Python counts columns in UTF-8 bytes; everything else here counts characters.
    const lines = content.split(/\r?\n/);
    return parsed.map((hit) => ({
      ...hit,
      column: Buffer.from(lines[hit.line - 1] ?? "", "utf8").subarray(0, hit.column - 1).toString("utf8").length + 1
    }));
  } catch {
    return undefined;
  }
}
