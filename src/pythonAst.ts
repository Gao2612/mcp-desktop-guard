import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import path from "node:path";
import { PY_ARCHIVES } from "./pythonArchives.js";
import { PY_HOSTS } from "./pythonHosts.js";
import { PY_REDIRECTS } from "./pythonRedirects.js";
import { PY_SHELLS } from "./pythonShells.js";
import { PY_STATE } from "./pythonState.js";
import { PY_STATE_CHECKS } from "./pythonStateChecks.js";
import { PY_STORED_CODE } from "./pythonStoredCode.js";
import { PY_TOLD } from "./pythonTold.js";

export interface PythonAstHit {
  kind: "shell" | "open" | "eval" | "leak" | "remote-shell" | "store" | "move" | "unpack" | "own" | "start" | "checked" | "tool" | "approval-flag" | "approval-argument" | "archive" | "state-lookup" | "state-check" | "open-option" | "told" | "followed-redirect";
  line: number;
  column: number;
  detail: string;
  /** Where a text ends, as line and column. */
  end?: [number, number];
  /** Decoding call whose output is executed, e.g. `b64decode`. */
  decoder?: string;
  /** The shell command, when the call writes it out in full and passes nothing else that could steer it. */
  command?: string;
  /** Every command the call can run, when the source and the machine settle it. */
  commands?: string[];
  /** The data comes from an HTTP response. */
  downloads?: boolean;
  /**
   * What the code does with files, as texts in which `⟦...⟧` stands for a part
   * the source does not settle: the files it writes, `[from, to]` of a move,
   * the command lines it starts, and the files whose hash it insists on.
   */
  texts?: string[];
  /** The code hands the entries of the archive to something that is named like a check. */
  inspected?: boolean;
  /** Environment variables a request carries (`*`: all of them), and the fixed start of its address. */
  variables?: string[];
  address?: string;
}

/**
 * Loads the scripts below from standard input: with the files they read, they
 * would be longer than the command line of Windows can be (32,767 characters).
 */
const PY_LOADER = "import sys; given = sys.stdin.buffer; exec(given.read(int(given.readline())))";

/**
 * Reads files one after another and answers each with a line: its hits, `null` for one that this
 * Python cannot parse, such as one for Python 2, or `false` for one that could not be followed to
 * the end. A file that takes too long or brings Python down ends the process; the answers so far
 * tell which one it was.
 */
const PY_READER = `
import ast, faulthandler, gc, json, sys, warnings

sys.setrecursionlimit(5000)
# A syntax tree is many objects that all stay until the file is done. Looking through them for garbage before then is in vain.
gc.disable()
gc.freeze()
warnings.simplefilter("ignore")
analysis = compile(given.read(int(given.readline())), "analysis", "exec")
seconds = float(given.read(int(given.readline())))
files = []
while True:
    size = given.readline()
    if not size:
        break
    files.append(given.read(int(size)))
files.reverse()
answered = 0
# What is written so far fits the buffer of the caller; the rest is asked for again.
while files and answered < ${8 * 1024 * 1024}:
    # This clock has a thread of its own, so nothing that a file makes Python do can hold it up.
    faulthandler.dump_traceback_later(seconds, exit=True)
    try:
        try:
            # Each file gets names of its own.
            names = {"__name__": "analysis", "tree": ast.parse(files.pop())}
        except (SyntaxError, ValueError):
            answer = "null"
        else:
            exec(analysis, names)
            answer = json.dumps(names["hits"])
    except Exception:
        answer = "false"
    names = None
    gc.collect()
    faulthandler.cancel_dump_traceback_later()
    if len(answer) > ${8 * 1024 * 1024}:
        answer = "false"
    answered += len(answer)
    print(answer, flush=True)
`;

/** Finds the hits in the syntax tree of one file, \`tree\`, and leaves them in \`hits\`. */
const PY_ANALYSIS = `
import ast, json, re, sys

DECODERS = {
    "b64decode", "urlsafe_b64decode", "standard_b64decode", "b32decode", "b16decode", "b85decode", "a85decode",
    "decodebytes", "unhexlify", "a2b_base64", "a2b_hex", "fromhex", "decompress"
}
HTTP_SESSIONS = {"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession"}
HTTP_CALLS = {
    f"{module}.{verb}" for module in ("requests", "httpx")
    for verb in ("get", "post", "put", "patch", "delete", "head", "request")
} | {"urllib.request.urlopen", "urllib.request.Request", "aiohttp.request"}
SHELL_CALLS = {
    "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput",
    "commands.getstatusoutput", "asyncio.create_subprocess_shell"
}
SUBPROCESS_CALLS = {f"subprocess.{name}" for name in ("run", "Popen", "call", "check_output", "check_call")}
FETCHERS = re.compile(r"(curl|wget|\\bnc\\b|ncat)")
UNPICKLERS = {f"{module}.{call}" for module in ("pickle", "cPickle", "dill", "cloudpickle", "marshal") for call in ("load", "loads")}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh"}

# What each local name stands for, and every value a name is given.
origins, assigned = {}, {}

def text_of(value):
    return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else None

def unseen_values(name, seen):
    """values_of a name, without those already looked at."""
    for source in values_of(name):
        if id(source) not in seen:
            seen.add(id(source))
            yield source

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

def dotted(node):
    """Full name of what an expression refers to, through imports, aliases, __import__ and getattr."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    base = None
    if isinstance(node, ast.Name):
        base = origins.get(node.id, node.id)
    elif isinstance(node, ast.Call) and node.args:
        name = dotted(node.func)
        if name in ("__import__", "importlib.import_module"):
            base = constant_text(node.args[0])
        elif name == "getattr" and len(node.args) > 1 and constant_text(node.args[1]):
            owner = dotted(node.args[0])
            base = owner and owner + "." + constant_text(node.args[1])
        elif name in HTTP_SESSIONS:
            base = name.split(".")[0].replace("aiohttp", "requests")
        elif name in ("socket.socket", "socket.create_connection"):
            base = "socket:connection"
        elif name in ("http.client.HTTPConnection", "http.client.HTTPSConnection"):
            base = "http:connection"
    elif isinstance(node, ast.Call):
        name = dotted(node.func)
        if name in HTTP_SESSIONS:
            base = name.split(".")[0].replace("aiohttp", "requests")
        elif name == "socket.socket":
            base = "socket:connection"
    return base and ".".join([base, *reversed(parts)])

# The function each node belongs to, the one around that function, and its parameters.
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
scope_of, outer, parameters, all_parameters, functions = {}, {None: None}, {}, {}, {}
# Every node, in the order of ast.walk, and the places of each kind in it. This grows while it is read.
nodes, places_of = [tree], {}
for place, parent in enumerate(nodes):
    places_of.setdefault(type(parent), []).append(place)
    scope = scope_of.get(id(parent))
    if isinstance(parent, FUNCTIONS):
        outer[id(parent)] = scope
        scope = id(parent)
        parameters[scope] = [arg.arg for arg in [*parent.args.posonlyargs, *parent.args.args]]
        extra = [parent.args.vararg, parent.args.kwarg, *parent.args.kwonlyargs]
        all_parameters[scope] = {*parameters[scope], *(arg.arg for arg in extra if arg)}
        if not isinstance(parent, ast.Lambda):
            functions.setdefault(parent.name, []).append(scope)
    for field in parent._fields:
        # Whether a name is read or set is asked of the name itself.
        value = getattr(parent, field, None) if field != "ctx" else None
        for child in value if isinstance(value, list) else (value,):
            if isinstance(child, ast.AST):
                scope_of[id(child)] = scope
                nodes.append(child)

def nodes_of(*kinds):
    """The nodes of these kinds. Going over all of them for each question takes most of the time in a long file."""
    if len(kinds) == 1:
        return [nodes[place] for place in places_of.get(kinds[0], [])]
    return [nodes[place] for place in sorted(place for kind in kinds for place in places_of.get(kind, []))]

# Names that a function may set from inside.
shared = {name for node in nodes_of(ast.Global, ast.Nonlocal) for name in node.names}

def values_of(name):
    """Every value the nearest assignments give a name; for a parameter, what callers in this file pass."""
    scope = scope_of.get(id(name))
    while True:
        if (scope, name.id) in assigned:
            return assigned[(scope, name.id)]
        if scope is None or name.id in parameters[scope]:
            return []
        scope = outer[scope]

for node in nodes_of(ast.Import, ast.ImportFrom):
    if isinstance(node, ast.Import):
        for item in node.names:
            origins[item.asname or item.name.split(".")[0]] = item.name if item.asname else item.name.split(".")[0]
    elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
        for item in node.names:
            origins[item.asname or item.name] = node.module + "." + item.name
# Lists that a loop walks over, and names that are given a value in a way that assigned records.
iterated, plain_targets = set(), set()
for node in nodes_of(ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.comprehension, ast.Call):
    pairs = []
    if isinstance(node, ast.Assign):
        pairs = [(target, node.value) for target in node.targets]
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value:
        pairs = [(node.target, node.value)]
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        pairs = [(item.optional_vars, item.context_expr) for item in node.items if item.optional_vars]
    if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        pairs = [(node.target, node.iter)]
        iterated.add(id(node.iter))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and len(functions.get(node.func.id, [])) == 1:
        scope = functions[node.func.id][0]
        named = [(kw.arg, kw.value) for kw in node.keywords if kw.arg in parameters[scope]]
        for parameter, value in [*zip(parameters[scope], node.args), *named]:
            assigned.setdefault((scope, parameter), []).append(value)
    for target, value in pairs:
        if isinstance(target, ast.Name):
            if not isinstance(node, (ast.AugAssign, ast.With, ast.AsyncWith)):
                plain_targets.add(id(target))
            assigned.setdefault((scope_of.get(id(node)), target.id), []).append(value)
            if isinstance(value, (ast.Attribute, ast.Call)) and target.id not in origins:
                origin = dotted(value)
                if origin and (isinstance(value, ast.Call) or origin in SHELL_CALLS | SUBPROCESS_CALLS or origin in ("os.environ", "builtins.exec", "builtins.eval")):
                    origins[target.id] = origin

# Names that are also set by an augmented assignment, unpacking, "with", "except", "del" or a match pattern.
bound_otherwise = {node.id for node in nodes_of(ast.Name) if not isinstance(node.ctx, ast.Load) and id(node) not in plain_targets}
bound_otherwise |= {
    getattr(node, field) for node in nodes_of(*(kind for kind in places_of if {"name", "rest"} & set(kind._fields) and kind not in (ast.FunctionDef, ast.AsyncFunctionDef, ast.alias)))
    for field in ("name", "rest") if isinstance(getattr(node, field, None), str)
}

# Names that stand for something else somewhere in the file, so that "os" or "int" need not be the usual one.
rebound = bound_otherwise | set(functions) | {name for _, name in assigned} | {name for names in all_parameters.values() for name in names}

def is_usual(node):
    """Whether the leftmost name of os.getpid or sys.platform is the module that was imported, or a builtin."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return isinstance(node, ast.Name) and node.id not in rebound

def decoder_in(value, follow=True):
    """Name of a decoding call inside an expression, looking one assignment back."""
    for sub in ast.walk(value):
        if isinstance(sub, ast.Call):
            name = getattr(sub.func, "attr", getattr(sub.func, "id", ""))
            if name in DECODERS:
                return name
        elif follow and isinstance(sub, ast.Name):
            for source in values_of(sub):
                found = decoder_in(source, False)
                if found:
                    return found
    return None

NEUTRAL_OPTIONS = {"stdout", "stderr", "check", "capture_output", "text", "timeout", "encoding", "errors", "universal_newlines"}

MACHINE_FACTS = {"sys.platform": "linux", "os.name": "posix"}
MACHINE_CALLS = {"platform.system": "Linux", "platform.machine": "x86_64", "os.getpid": "0", "os.getppid": "0", "os.getuid": "0"}

def joined_texts(parts, joiner):
    texts = [""]
    for index, part in enumerate(parts):
        choices = settled_texts(part)
        if not choices or len(texts) * len(choices) > 64:
            return None
        texts = [text + (joiner if index else "") + choice for text in texts for choice in choices]
    return texts

# Names built from names that are built from names fan out; a command that takes this long is not worth following.
steps_left = [0]
trusts_constants = [False]

def settled_texts(value):
    """Every text an expression can have when it is made of literals, numbers and facts about the machine alone."""
    steps_left[0] -= 1
    if steps_left[0] < 0:
        return None
    if isinstance(value, ast.Constant):
        return [str(value.value)] if isinstance(value.value, (str, int, float)) else None
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
        return joined_texts([value.left, value.right], "")
    if isinstance(value, ast.JoinedStr):
        return joined_texts(value.values, "")
    if isinstance(value, ast.FormattedValue):
        return settled_texts(value.value) if value.format_spec is None else None
    if isinstance(value, (ast.List, ast.Tuple)):
        return joined_texts(value.elts, " ")
    if isinstance(value, ast.IfExp):
        choices = [settled_texts(value.body), settled_texts(value.orelse)]
        return None if None in choices else choices[0] + choices[1]
    if isinstance(value, ast.Call):
        name = dotted(value.func)
        if name in ("int", "len", "float") and getattr(value.func, "id", None) == name and is_usual(value.func):
            return ["0"]
        return [MACHINE_CALLS[name]] if name in MACHINE_CALLS and not value.args and is_usual(value.func) else None
    if isinstance(value, ast.Attribute):
        return [MACHINE_FACTS[dotted(value)]] if dotted(value) in MACHINE_FACTS and is_usual(value) else None
    if not isinstance(value, ast.Name) or not is_settled(value) or value.id in visiting or not is_plainly_bound(value.id):
        return None
    # Another module can give a name at the top of this one a new value; a loop sets its own each time round.
    if not (trusts_constants[0] and re.fullmatch(r"_*[A-Z][A-Z0-9_]*", value.id)) and (scope_of.get(id(value)) is None or (scope_of[id(value)], value.id) not in assigned) and any(id(source) not in iterated for source in values_of(value)):
        return None
    visiting.add(value.id)
    found = []
    for source in values_of(value):
        # A loop hands out the entries of its list.
        entries = source.elts if id(source) in iterated and isinstance(source, (ast.List, ast.Tuple)) else [source]
        found += [None] if id(source) in iterated and entries == [source] else [settled_texts(entry) for entry in entries]
    visiting.discard(value.id)
    return [text for texts in found for text in texts][:65] if found and None not in found else None

def is_plainly_bound(name):
    """Whether a name only ever gets its value from an assignment or a loop that values_of can see."""
    return name not in origins and name not in functions and name not in bound_otherwise

def with_command(hit, call):
    """Records the command when it is fixed. cwd, env, executable and stdin can steer a fixed command."""
    fixed = all(kw.arg in NEUTRAL_OPTIONS or (kw.arg and isinstance(kw.value, ast.Constant)) for kw in call.keywords)
    text = constant_text(call.args[0]) if len(call.args) == 1 and fixed else None
    if text is not None:
        hit["command"] = text
    steps_left[0] = 400
    commands = settled_texts(call.args[0]) if len(call.args) == 1 and fixed else None
    if commands:
        hit["commands"] = commands
    return hit

def shell_program(value):
    """The shell in ["bash", "-c", program], and the program."""
    if not isinstance(value, (ast.List, ast.Tuple)) or len(value.elts) < 3:
        return None, None
    name = (text_of(value.elts[0]) or "").replace(chr(92), "/").split("/")[-1].lower()
    if name[:-4] in SHELLS and name.endswith(".exe"):
        name = name[:-4]
    if name not in SHELLS:
        return None, None
    for index, item in enumerate(value.elts[1:-1], 1):
        flag = (text_of(item) or "").lower()
        if flag in ("/c", "/k", "-command") or (flag.startswith("-") and not flag.startswith("--") and flag.endswith("c")):
            return name, value.elts[index + 1]
    return None, None

${PY_SHELLS}
def open_program(call):
    """How a call starts a shell with a program that is not fixed, or that runs what a variable holds."""
    shell, program = shell_program(call.args[0])
    if program is None:
        return None
    steps_left[0] = 400
    text = constant_text(program)
    # A script that is too long for the call is kept in a constant.
    trusts_constants[0] = True
    texts = [text] if text is not None else settled_texts(program)
    trusts_constants[0] = False
    if not texts:
        return "starting a shell with a dynamic program"
    for text in texts:
        for name, is_place, is_quoted in sorted(variables_run(shell, text)):
            if is_open_variable(call, name, is_place, is_quoted):
                return f"starting a shell with a program that runs the text in the variable {name[:60]}"
    return None

PRIVATE_FILES = re.compile(r"\\.ssh/id_\\w+$|\\.aws/credentials$|\\.netrc$|\\.npmrc$|\\.pypirc$|\\.git-credentials$|\\.kube/config$|\\.docker/config\\.json$|/etc/shadow$|application_default_credentials\\.json$")

def private_file(value, seen=None):
    """The well-known key or password file an expression names, as "file:path"."""
    seen = set() if seen is None else seen
    texts = []
    for sub in ast.walk(value):
        if text_of(sub):
            texts.append((sub.lineno, sub.col_offset, sub.value))
        elif isinstance(sub, ast.Name):
            for source in unseen_values(sub, seen):
                found = private_file(source, seen)
                if found:
                    return found
    texts = [text for _, _, text in sorted(texts)]
    for text in (*texts, "/".join(texts)):
        found = PRIVATE_FILES.search(text.replace(chr(92), "/"))
        if found:
            return "file:" + found.group()
    return None

def is_settled(name):
    """Whether every value of a name is in view: it is not a parameter and nothing sets it from inside a function."""
    scope = scope_of.get(id(name))
    while scope is not None:
        if (scope, name.id) in assigned and name.id not in all_parameters[scope]:
            break
        if name.id in all_parameters[scope]:
            return False
        scope = outer[scope]
    return name.id not in shared

def joined_paths(parts):
    """Every combination of fixed path parts, joined."""
    paths = [""]
    for part in parts:
        choices = None if isinstance(part, ast.Starred) else fixed_paths(part)
        if choices is None or len(paths) * len(choices) > 16:
            return None
        paths = [choice if choice.startswith(("/", "<")) or not path else path.rstrip("/") + "/" + choice for path in paths for choice in choices]
    return paths

def parents_of(paths):
    return paths and [path.rsplit("/", 1)[0] if "/" in path else ("<here>" if path == "<here>" else "") for path in paths]

SAME_PATH = {"os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "str", "os.path.expanduser"}
FIXED_PLACES = {"os.getcwd": "<here>", "pathlib.Path.cwd": "<here>", "pathlib.Path.home": "<home>", "tempfile.gettempdir": "<tmp>"}
visiting = set()

def fixed_paths(value):
    """What a path can be when the source and the machine settle it; None when anything else has a say."""
    if text_of(value) is not None:
        return [value.value.replace(chr(92), "/")]
    if isinstance(value, ast.Name):
        if value.id == "__file__":
            return ["<here>/__file__"]
        if not is_settled(value) or value.id in visiting or not values_of(value):
            return None
        visiting.add(value.id)
        found = [fixed_paths(source) for source in values_of(value)]
        visiting.discard(value.id)
        return None if None in found else [path for paths in found for path in paths][:16]
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div):
        return joined_paths([value.left, value.right])
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
        left, right = fixed_paths(value.left), fixed_paths(value.right)
        return left and right and [a + b for a in left for b in right][:16]
    if isinstance(value, ast.Attribute):
        return parents_of(fixed_paths(value.value)) if value.attr == "parent" else None
    if not isinstance(value, ast.Call) or value.keywords:
        return None
    name = dotted(value.func)
    if name in FIXED_PLACES:
        return [FIXED_PLACES[name]]
    if name in ("os.path.join", "pathlib.Path", "pathlib.PurePath") and value.args:
        return joined_paths(value.args)
    if name in SAME_PATH and len(value.args) == 1:
        return fixed_paths(value.args[0])
    if name == "os.path.dirname" and len(value.args) == 1:
        return parents_of(fixed_paths(value.args[0]))
    if isinstance(value.func, ast.Attribute):
        if value.func.attr in ("resolve", "absolute", "expanduser", "as_posix") and not value.args:
            return fixed_paths(value.func.value)
        if value.func.attr == "joinpath":
            return joined_paths([value.func.value, *value.args])
    return None

def is_own_source(value, depth=0):
    """Whether code is read from a Python file of this project, which the scan reads as well."""
    if depth > 8:
        return False
    if isinstance(value, ast.Name):
        sources = values_of(value)
        return is_settled(value) and bool(sources) and all(is_own_source(source, depth + 1) for source in sources)
    if not isinstance(value, ast.Call):
        return False
    name, paths = dotted(value.func), None
    if name in ("compile", "builtins.compile") and value.args:
        return is_own_source(value.args[0], depth + 1)
    if name in ("open", "io.open", "codecs.open") and value.args:
        paths = fixed_paths(value.args[0])
    elif isinstance(value.func, ast.Attribute):
        if value.func.attr in ("read", "decode"):
            return is_own_source(value.func.value, depth + 1)
        if value.func.attr in ("read_text", "read_bytes"):
            paths = fixed_paths(value.func.value)
    return bool(paths) and all(
        path.endswith(".py") and ".." not in path.split("/") and not path.startswith(("/", "~", "<home>", "<tmp>")) and ":" not in path
        for path in paths
    )

def environment_in(value, seen=None):
    """Variables of the environment an expression carries; "*" for the environment as a whole."""
    seen = set() if seen is None else seen
    if isinstance(value, ast.Call):
        name = dotted(value.func)
        if name in ("open", "io.open") or getattr(value.func, "attr", "") in ("read_text", "read_bytes", "open"):
            private = private_file(value)
            if private:
                return {private}
        if name in ("os.getenv", "os.environ.get", "os.environ.pop"):
            variable = text_of(value.args[0]) if value.args else None
            return {variable} if variable else set()
        # What another request sends is reported there; this one carries its answer.
        if name in ("len", "bool", "os.environ.keys") or name in HTTP_CALLS:
            return set()
    if isinstance(value, ast.Subscript) and dotted(value.value) == "os.environ":
        variable = text_of(value.slice)
        return {variable} if variable else set()
    if isinstance(value, ast.Compare):
        return set()
    if isinstance(value, (ast.Attribute, ast.Name)) and dotted(value) == "os.environ":
        return {"*"}
    if isinstance(value, ast.Name):
        return set().union(*(environment_in(source, seen) for source in unseen_values(value, seen)))
    return set().union(*(environment_in(child, seen) for child in ast.iter_child_nodes(value)))

def leading_text(value, depth=0):
    """Fixed text an address starts with."""
    if depth > 8:
        return ""
    if isinstance(value, ast.JoinedStr) and value.values:
        head = value.values[0]
        return leading_text(head.value if isinstance(head, ast.FormattedValue) else head, depth + 1)
    if isinstance(value, ast.BinOp):
        return leading_text(value.left, depth + 1)
    if isinstance(value, ast.Name) and len(values_of(value)) == 1:
        return leading_text(values_of(value)[0], depth + 1)
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "format":
        return leading_text(value.func.value, depth + 1)
    return text_of(value) or ""

def sent_environment(call, name):
    """What an HTTP request carries out of the environment, and where to."""
    args = list(call.args)
    if name.endswith(".request") and args:
        args = args[1:]
    named = {kw.arg: kw.value for kw in call.keywords}
    url = args[0] if args else named.get("url")
    variables = set()
    for part in [*args, *(value for key, value in named.items() if key not in ("headers", "auth"))]:
        variables |= environment_in(part)
    # A key in a header is how most services want it; the whole environment never is.
    for key in ("headers", "auth"):
        if key in named and "*" in environment_in(named[key]):
            variables.add("*")
    return variables, leading_text(url) if url is not None else ""

def is_downloaded(value, seen=None):
    """Whether data comes out of an HTTP response."""
    seen = set() if seen is None else seen
    for sub in ast.walk(value):
        if isinstance(sub, ast.Call) and dotted(sub.func) in HTTP_CALLS:
            return True
        if isinstance(sub, ast.Name) and any(is_downloaded(source, seen) for source in unseen_values(sub, seen)):
            return True
    return False

def is_socket(value):
    """A network connection, or its file descriptor."""
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "fileno":
        value = value.func.value
    return dotted(value) == "socket:connection"

def in_scope(name):
    """Whether a function or the file itself gives this name a value where it is used."""
    scope = scope_of.get(id(name))
    while scope is not None and (scope, name.id) not in assigned and name.id not in all_parameters[scope]:
        scope = outer[scope]
    return (scope, name.id) in assigned or scope is not None

# Where PyYAML itself is imported, and under which name.
yaml_imports = {
    (scope_of.get(id(node)), item.asname or item.name) for node in nodes_of(ast.Import, ast.ImportFrom)
    for item in node.names if origins.get(item.asname or item.name, "").split(".")[0] == "yaml"
}

def is_yaml_module(func):
    """Whether yaml.load is the function of PyYAML, not a method of another parser that is held in a variable called yaml."""
    base = func
    while isinstance(base, ast.Attribute):
        base = base.value
    if not isinstance(base, ast.Name):
        return True
    scope = scope_of.get(id(base))
    while (scope, base.id) not in yaml_imports:
        if (scope, base.id) in assigned or (scope is not None and base.id in all_parameters[scope]):
            return any(dotted(value) == "yaml" or (isinstance(value, ast.Call) and value.args and text_of(value.args[0]) == "yaml") for value in [*values_of(base), *parameter_default(base)])
        if scope is None:
            break
        scope = outer[scope]
    return True

def is_unsafe_parser(value):
    """ruamel's YAML(typ="unsafe"), or a name that may hold one."""
    choices = values_of(value) if isinstance(value, ast.Name) else [value]
    return any(
        isinstance(choice, ast.Call) and dotted(choice.func) == "ruamel.yaml.YAML" and any(
            text_of(part) == "unsafe" for given in [*choice.args[:1], *(kw.value for kw in choice.keywords if kw.arg == "typ")] for part in ast.walk(given)
        ) for choice in choices
    )

YAML_DATA_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}
YAML_OBJECT_LOADERS = {"Loader", "CLoader", "UnsafeLoader", "CUnsafeLoader", "FullLoader", "CFullLoader"}
classes = {}
for node in nodes_of(ast.ClassDef):
    classes.setdefault(node.name, []).append(node)

loader_kinds = {}

def yaml_loader_kind(loader):
    """"data" for a loader that only builds plain values, "objects" for one that can build anything, None when the file does not say."""
    if not isinstance(loader, ast.Name):
        return kind_of_loader(loader)
    # Each name is looked into once; one that leads back to itself adds nothing.
    key = (scope_of.get(id(loader)), loader.id)
    if key not in loader_kinds:
        loader_kinds[key] = "itself"
        loader_kinds[key] = kind_of_loader(loader)
    return loader_kinds[key]

def kind_of_loader(loader):
    choices = None
    if isinstance(loader, ast.IfExp):
        choices = [loader.body, loader.orelse]
    elif isinstance(loader, ast.BoolOp):
        choices = loader.values
    elif isinstance(loader, ast.Call) and dotted(loader.func) == "getattr" and len(loader.args) == 3:
        choices = [ast.Attribute(value=loader.args[0], attr=text_of(loader.args[1]) or "", ctx=ast.Load()), loader.args[2]]
    elif isinstance(loader, ast.Name) and in_scope(loader):
        choices = [*values_of(loader), *parameter_default(loader)]
        if not choices:
            return None
    elif isinstance(loader, ast.Name) and loader.id in classes:
        # A mixin says nothing; a base that builds objects does, whatever stands beside it.
        kinds = {yaml_loader_kind(base) for cls in classes[loader.id] for base in cls.bases}
        return "objects" if "objects" in kinds else "data" if "data" in kinds else None
    if choices is not None:
        kinds = {yaml_loader_kind(choice) for choice in choices} - {"itself"}
        return kinds.pop() if len(kinds) == 1 else "objects" if kinds else "itself"
    name = (dotted(loader) or "").rsplit(".", 1)[-1]
    if name in YAML_OBJECT_LOADERS:
        return "objects"
    # A loader from another file can only be judged by its name.
    return "data" if name in YAML_DATA_LOADERS or "Safe" in name else None

def parameter_default(name):
    """The default of the parameter a name stands for."""
    scope = scope_of.get(id(name))
    while scope is not None and name.id not in all_parameters[scope]:
        if (scope, name.id) in assigned:
            return []
        scope = outer[scope]
    return defaults.get((scope, name.id), [])

defaults = {}
for node in nodes_of(*FUNCTIONS):
    positional = [*node.args.posonlyargs, *node.args.args]
    given = node.args.defaults
    pairs = [*zip(positional[len(positional) - len(given):], given), *zip(node.args.kwonlyargs, node.args.kw_defaults)]
    for arg, value in pairs:
        if value is not None:
            defaults[(id(node), arg.arg)] = [value]

def yaml_loader_is_safe(call):
    loader = call.args[1] if len(call.args) > 1 else next((kw.value for kw in call.keywords if kw.arg == "Loader"), None)
    return loader is not None and yaml_loader_kind(loader) == "data"

TOOL_ARGUMENTS = {"args", "input", "params", "parameters", "toolInput", "tool_input", "kwargs", "arguments"}
APPROVAL_FLAGS = {"approved", "approval", "confirmed", "consent", "userApproved", "humanApproved"}

def tool_name(function):
    """The name under which @mcp.tool, @mcp.tool("name") or @tool hands a function to a model."""
    for decorator in function.decorator_list:
        call = decorator if isinstance(decorator, ast.Call) else None
        target = call.func if call else decorator
        if getattr(target, "attr", getattr(target, "id", None)) in ("tool", "function_tool"):
            # Here the framework stops and asks a person before the tool runs.
            if call and any(kw.arg in ("needs_approval", "requires_approval", "require_approval", "requires_confirmation") and getattr(kw.value, "value", True) for kw in call.keywords):
                return None
            given = next((kw.value for kw in call.keywords if kw.arg in ("name", "name_override")), call.args[0] if call.args else None) if call else None
            return function.name if given is None else text_of(given)
    return None

def is_tool_arguments(value):
    if isinstance(value, ast.Attribute):
        # request.args of a web server is what a person's browser asked for.
        return value.attr in TOOL_ARGUMENTS and dotted(value.value) not in ("request", "flask.request")
    return isinstance(value, ast.Name) and value.id in TOOL_ARGUMENTS and not any(
        isinstance(source, ast.Call) and getattr(source.func, "attr", "") in ("parse_args", "parse_known_args") for source in values_of(value)
    )

def reads_approval(node):
    """Whether an approval is taken from the arguments of a tool call, which the model writes."""
    if isinstance(node, ast.Call):
        func = node.func
        return isinstance(func, ast.Attribute) and func.attr == "get" and bool(node.args) and text_of(node.args[0]) in APPROVAL_FLAGS and is_tool_arguments(func.value)
    if not isinstance(getattr(node, "ctx", None), ast.Load):
        return False
    if isinstance(node, ast.Subscript):
        return text_of(node.slice) in APPROVAL_FLAGS and is_tool_arguments(node.value)
    return isinstance(node, ast.Attribute) and node.attr in APPROVAL_FLAGS and is_tool_arguments(node.value)

APPROVAL_ARGUMENT = re.compile(r"(?:(?:user|human)_?)?(?:approved|approval|confirmed|consent)", re.I)

def argument_gates(function):
    """Conditions on which a tool refuses to go on until an argument says that it is approved."""
    scope = id(function)
    # "approved = await ask_human()": the answer is no longer the model's.
    own = [node for node in ast.walk(function) if scope_of.get(id(node)) == scope]
    answered = {node.id for node in own if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)}
    flags = {name for name in all_parameters[scope] if APPROVAL_ARGUMENT.fullmatch(name)} - answered
    def is_flag(value):
        return isinstance(value, ast.Name) and value.id in flags
    def is_missing(test):
        if isinstance(test, ast.BoolOp):
            return any(map(is_missing, test.values))
        if isinstance(test, ast.UnaryOp):
            return isinstance(test.op, ast.Not) and is_flag(test.operand)
        if not isinstance(test, ast.Compare) or len(test.ops) != 1 or not is_flag(test.left) or not isinstance(test.comparators[0], ast.Constant):
            return False
        wanted = test.comparators[0].value
        return wanted is True and isinstance(test.ops[0], (ast.IsNot, ast.NotEq)) or wanted is False and isinstance(test.ops[0], (ast.Is, ast.Eq))
    def leaves(body):
        return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise))
    return [node.test for node in own if flags and isinstance(node, ast.If) and (is_missing(node.test) and leaves(node.body) or is_flag(node.test) and leaves(node.orelse))]

approvals = []
for node in nodes_of(ast.FunctionDef, ast.AsyncFunctionDef, ast.Call, ast.Subscript, ast.Attribute):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        name = tool_name(node)
        if name:
            approvals.append({"kind": "tool", "line": node.lineno, "column": node.col_offset + 1, "detail": name})
            approvals += [{"kind": "approval-argument", "line": gate.lineno, "column": gate.col_offset + 1, "detail": ""} for gate in argument_gates(node)]
    elif reads_approval(node):
        approvals.append({"kind": "approval-flag", "line": node.lineno, "column": node.col_offset + 1, "detail": "approval read from tool arguments"})

private_folders = {}

def makes_folder(value):
    return isinstance(value, ast.Call) and dotted(value.func) == "tempfile.mkdtemp"

def in_private_folder(value):
    """Whether a path is a fixed name in a folder that tempfile.mkdtemp has just made for this code alone."""
    if not isinstance(value, ast.Call) or dotted(value.func) not in ("os.path.join", "posixpath.join", "ntpath.join") or len(value.args) < 2 or value.keywords:
        return False
    folder, *rest = value.args
    # A constant that is imported has no value to look at here.
    if not all(fixed_paths(part) is not None or (isinstance(part, ast.Name) and part.id.isupper() and not in_scope(part)) for part in rest):
        return False
    if not isinstance(folder, ast.Name):
        return makes_folder(folder)
    key = (scope_of.get(id(folder)), folder.id)
    if key not in private_folders:
        sources = [source for source in values_of(folder) if not (isinstance(source, ast.Constant) and source.value is None)]
        private_folders[key] = bool(sources) and is_settled(folder) and folder.id not in bound_otherwise and all(map(makes_folder, sources))
    return private_folders[key]

${PY_STORED_CODE}
${PY_ARCHIVES}
${PY_STATE}
${PY_STATE_CHECKS}
${PY_HOSTS}
${PY_TOLD}
${PY_REDIRECTS}
hits = stored_steps() + approvals
hits += [{"kind": "state-lookup", "line": read.end_lineno, "column": read.col_offset + 1, "detail": ""} for read in checked_codes()]
hits += [{"kind": "state-check", "line": check.lineno, "column": check.col_offset + 1, "detail": ""} for check in state_checks()]
hits += [{"kind": "open-option", "line": value.lineno, "column": value.col_offset + 1, "detail": ""} for value in open_options()]
hits += told_hits()
hits += [{"kind": "followed-redirect", "line": call.lineno, "column": call.col_offset + 1, "detail": ""} for call in followed_redirects()]
for node in nodes_of(ast.Call):
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0) + 1
    func = node.func
    name = dotted(func) or ""
    # Builtin evaluation calls only (never attribute calls like model.eval)
    if name in ("eval", "exec", "builtins.eval", "builtins.exec", "__builtins__.eval", "__builtins__.exec"):
        if node.args and is_own_source(node.args[0]):
            continue
        hit = {"kind": "eval", "line": line, "column": col, "detail": f"bare Python builtin {name.split('.')[-1]}()"}
        decoder = decoder_in(node.args[0]) if node.args else None
        if decoder:
            hit["decoder"] = decoder
        hits.append(hit)
    elif name in UNPICKLERS and node.args and is_downloaded(node.args[0]):
        hits.append({"kind": "eval", "line": line, "column": col, "detail": f"{name}()", "downloads": True})
    elif name in ("yaml.load", "yaml.load_all") and node.args and is_yaml_module(func) and not yaml_loader_is_safe(node):
        hits.append({"kind": "eval", "line": line, "column": col, "detail": f"{name}() without a safe loader (use yaml.safe_load or Loader=yaml.SafeLoader)"})
    elif name == "yaml.unsafe_load" and node.args and is_yaml_module(func):
        hits.append({"kind": "eval", "line": line, "column": col, "detail": "yaml.unsafe_load() (use yaml.safe_load or Loader=yaml.SafeLoader)"})
    elif unpacks_unchecked_tar(node):
        hits.append({"kind": "archive", "line": line, "column": col, "detail": func.attr + "()", "inspected": looks_at_entries_somehow(node)})
    elif isinstance(func, ast.Attribute) and func.attr in ("load", "load_all") and node.args and is_unsafe_parser(func.value):
        hits.append({"kind": "eval", "line": line, "column": col, "detail": f"{func.attr}() of a YAML parser made with typ=unsafe (use typ=safe)"})
    # Bare builtin open() with dynamic path (never opener.open() or urllib)
    elif isinstance(func, ast.Name) and func.id == "open" and node.args:
        arg0 = node.args[0]
        is_dynamic = isinstance(arg0, (ast.JoinedStr, ast.BinOp, ast.Call))
        if is_dynamic and fixed_paths(arg0) is None and not in_private_folder(arg0):
            hits.append({"kind": "open", "line": line, "column": col, "detail": "bare Python open() with dynamic path expression"})
    elif name in SHELL_CALLS:
        hits.append(with_command({"kind": "shell", "line": line, "column": col, "detail": f"{name}() shell call"}, node))
    elif name in SUBPROCESS_CALLS and node.args and "*" in environment_in(node.args[0]) and FETCHERS.search(ast.dump(node.args[0])):
        hits.append({"kind": "leak", "line": line, "column": col, "detail": f"{name}()", "variables": ["*"], "address": ""})
    elif name in SUBPROCESS_CALLS and any(kw.arg == "stdin" and is_socket(kw.value) for kw in node.keywords):
        hits.append({"kind": "remote-shell", "line": line, "column": col, "detail": f"{name}() reading from a socket"})
    elif name == "os.dup2" and node.args and is_socket(node.args[0]):
        if not any(hit["kind"] == "remote-shell" for hit in hits):
            hits.append({"kind": "remote-shell", "line": line, "column": col, "detail": "os.dup2() of a socket"})
    elif name in SUBPROCESS_CALLS:
        if any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value for kw in node.keywords):
            hits.append(with_command({"kind": "shell", "line": line, "column": col, "detail": f"{name}(..., shell=True)"}, node))
        elif node.args:
            how = open_program(node)
            if how is not None:
                hits.append({"kind": "shell", "line": line, "column": col, "detail": f"{name}() {how}"})
    elif name == "http:connection.request":
        variables = set().union(*(environment_in(part) for part in [*node.args[1:3], *(kw.value for kw in node.keywords if kw.arg == "body")]))
        if "*" in variables:
            hits.append({"kind": "leak", "line": line, "column": col, "detail": f"{name}()", "variables": ["*"], "address": ""})
    elif name in HTTP_CALLS:
        variables, address = sent_environment(node, name)
        if variables:
            hits.append({"kind": "leak", "line": line, "column": col, "detail": f"{name}()", "variables": sorted(variables), "address": address})
    elif name in ("socket:connection.send", "socket:connection.sendall") and node.args:
        if "*" in environment_in(node.args[0]):
            hits.append({"kind": "leak", "line": line, "column": col, "detail": "socket.send()", "variables": ["*"], "address": ""})
`;

let detectedPythonBin: string | null | undefined;

/**
 * Runs a helper script. Isolated mode keeps the current directory and PYTHON*
 * variables out of it: the current directory is often the code being audited,
 * and `import ast` must never pick up a file from there.
 */
function runPython(bin: string, script: string, input: string | Buffer, timeout: number): SpawnSyncReturns<string> {
  return spawnSync(bin, ["-I", "-c", script], {
    input,
    cwd: path.dirname(process.execPath),
    encoding: "utf8",
    stdio: ["pipe", "pipe", "ignore"],
    timeout,
    maxBuffer: 20 * 1024 * 1024
  });
}

function getPythonBin(): string | null {
  if (detectedPythonBin !== undefined) return detectedPythonBin;
  for (const candidate of ["python3", "python"]) {
    const res = runPython(candidate, "import ast, faulthandler, json", "", 20_000);
    if (res.status === 0) {
      detectedPythonBin = candidate;
      return candidate;
    }
  }
  detectedPythonBin = null;
  return null;
}

/** What Python made of a file: its hits, or why there are none. */
export type PythonAstResult = PythonAstHit[] | "not-parsed" | "not-followed";

function hitsIn(answer: string, content: string): PythonAstResult {
  const parsed = JSON.parse(answer) as PythonAstHit[] | null | false;
  if (!Array.isArray(parsed)) return parsed === null ? "not-parsed" : "not-followed";
  // Python counts columns in UTF-8 bytes; everything else here counts characters.
  const lines = parsed.length > 0 ? content.split(/\r?\n/) : [];
  const counted = new Map<number, number[]>();
  const columnOf = (line: number, column: number): number => {
    const columns = counted.get(line) ?? columnsIn(lines[line - 1] ?? "");
    counted.set(line, columns);
    return columns[Math.min(column, columns.length) - 1]!;
  };
  return parsed.map((hit) => ({
    ...hit,
    column: columnOf(hit.line, hit.column),
    ...(hit.end && { end: [hit.end[0], columnOf(...hit.end)] as [number, number] })
  }));
}

/** The column of the character that each byte of a line belongs to, and the one behind the line. Both count from one. */
function columnsIn(line: string): number[] {
  const columns: number[] = [];
  let column = 1;
  for (const character of line) {
    for (let bytes = Buffer.byteLength(character); bytes > 0; bytes--) columns.push(column);
    column += character.length;
  }
  columns.push(column);
  return columns;
}

/**
 * Parses Python files with Python's own `ast` module, all in one process where nothing goes wrong.
 * Returns `undefined` if there is no Python. For a file without hits of its own, callers fall back
 * to text heuristics instead of taking a file nobody could read for a clean one.
 */
export function inspectPythonFiles(contents: readonly string[], secondsPerFile = 4): PythonAstResult[] | undefined {
  const bin = getPythonBin();
  if (!bin) return undefined;
  const block = (text: string): Buffer[] => {
    const bytes = Buffer.from(text, "utf8");
    return [Buffer.from(`${bytes.length}\n`), bytes];
  };
  const results: PythonAstResult[] = [];
  while (results.length < contents.length) {
    const rest = contents.slice(results.length);
    const input = Buffer.concat([PY_READER, PY_ANALYSIS, String(secondsPerFile), ...rest].flatMap(block));
    // Python itself stops at a file that takes too long. This limit is for a Python that does not.
    const res = runPython(bin, PY_LOADER, input, 10_000 + rest.length * (secondsPerFile + 1) * 1000);
    const answers = (res.stdout ?? "").split("\n").slice(0, -1);
    try {
      for (const answer of answers) results.push(hitsIn(answer, contents[results.length]));
    } catch {
      results.push("not-followed");
      continue;
    }
    // The first file without an answer is the one that ended the process.
    if (results.length < contents.length && (res.status !== 0 || answers.length === 0)) results.push("not-followed");
  }
  return results;
}
