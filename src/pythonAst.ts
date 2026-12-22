import { spawnSync } from "node:child_process";

export interface PythonAstHit {
  kind: "shell" | "open" | "eval";
  line: number;
  column: number;
  detail: string;
}

const PY_AST_SCRIPT = `
import ast, json, sys

src = sys.stdin.read()
try:
    tree = ast.parse(src)
except SyntaxError:
    print("[]")
    sys.exit(0)

hits = []
for node in ast.walk(tree):
    if not isinstance(node, ast.Call):
        continue
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0) + 1
    func = node.func
    # Bare builtin evaluation calls only (never attribute calls like model.eval)
    if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
        hits.append({"kind": "eval", "line": line, "column": col, "detail": f"bare Python builtin {func.id}()"})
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
            hits.append({"kind": "shell", "line": line, "column": col, "detail": f"os.{func.attr}() shell call"})
        elif owner == "subprocess" and func.attr in ("run", "Popen", "call", "check_output", "check_call"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    hits.append({"kind": "shell", "line": line, "column": col, "detail": f"subprocess.{func.attr}(..., shell=True)"})
print(json.dumps(hits))
`;

let detectedPythonBin: string | null | undefined;

function getPythonBin(): string | null {
  if (detectedPythonBin !== undefined) return detectedPythonBin;
  for (const candidate of ["python3", "python"]) {
    const res = spawnSync(candidate, ["--version"], { encoding: "utf8", timeout: 2000 });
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
 * Returns `undefined` if Python is unavailable so callers can gracefully fall back to heuristics.
 */
export function inspectPythonAst(content: string): PythonAstHit[] | undefined {
  const py = getPythonBin();
  if (!py) return undefined;
  const res = spawnSync(py, ["-c", PY_AST_SCRIPT], {
    input: content,
    encoding: "utf8",
    timeout: 4000,
    maxBuffer: 2 * 1024 * 1024
  });
  if (res.status !== 0 || !res.stdout) return undefined;
  try {
    const parsed = JSON.parse(res.stdout) as PythonAstHit[];
    return Array.isArray(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}
