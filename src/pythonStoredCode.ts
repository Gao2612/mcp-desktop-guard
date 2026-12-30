/**
 * Part of the Python helper in pythonAst.ts, which declares what is used here.
 * It reports the files a program writes with downloaded or decoded text, moves,
 * starts and checks; storedCode.ts puts these together.
 */
export const PY_STORED_CODE = String.raw`
class_of, updates, function_bodies, returns = {}, {}, {}, {}
for node in nodes_of(ast.ClassDef, ast.Call, ast.FunctionDef, ast.AsyncFunctionDef, ast.Return, ast.Yield):
    if isinstance(node, ast.ClassDef):
        for sub in ast.walk(node):
            class_of[id(sub)] = node.name
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "update" and isinstance(node.func.value, ast.Name):
        updates.setdefault(node.func.value.id, []).append(node)
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        function_bodies[id(node)] = node.body
    elif isinstance(node, (ast.Return, ast.Yield)) and node.value:
        returns.setdefault(scope_of.get(id(node)), []).append(node.value)

OPENERS = {"open", "io.open", "codecs.open", "os.fdopen"}
SAME_TEXT = SAME_PATH | {"shlex.quote", "repr"}
PLACES = {*FIXED_PLACES, "os.getenv", "os.environ.get"}
STARTERS = re.compile(r"(?:os\.(?:exec[lv]p?e?|posix_spawnp?)|asyncio\.create_subprocess_exec)$")
STOPPING_CALLS = {"sys.exit", "exit", "quit", "os._exit", "os.abort"}
CHECKER = re.compile(r"(?:verif|check|validat|assert)\w*(?:sha|hash|sum|integrity|digest|signature)|(?:sha\d*|hash|checksum|integrity|digest|signature)\w*(?:verif|check|valid|match)", re.I)
MAX_TEXTS = 200
text_steps = [20000]
known_texts, asking = {}, set()

def mark(text):
    return "\u27e6" + "".join(str(text).split()) + "\u27e7"

def combined(parts, joiner=""):
    texts = [""]
    for index, part in enumerate(parts):
        texts = [(text + (joiner if index else "") + end)[:20000] for text in texts for end in part][:MAX_TEXTS]
    return texts

def texts_of(value):
    """The ways a text can read, with a mark for each part that the source does not settle."""
    if id(value) in known_texts:
        return known_texts[id(value)]
    text_steps[0] -= 1
    if id(value) in asking or len(asking) > 60 or text_steps[0] < 0:
        return [mark(id(value))]
    asking.add(id(value))
    found = list(dict.fromkeys(read_texts(value)))[:MAX_TEXTS]
    asking.discard(id(value))
    known_texts[id(value)] = found
    return found

def declared_in(name):
    scope = scope_of.get(id(name))
    while scope is not None and (scope, name.id) not in assigned and name.id not in all_parameters[scope]:
        scope = outer[scope]
    return scope

def is_parameter(name):
    scope = declared_in(name)
    return scope is not None and name.id in all_parameters[scope]

def function_called(call):
    """The one function of this file that a call names, if there is one."""
    made = functions.get(call.func.id, []) if isinstance(call.func, ast.Name) else []
    return made[0] if len(made) == 1 else None

def read_texts(value):
    if isinstance(value, ast.Constant):
        return [value.value.decode("utf-8", "replace") if isinstance(value.value, bytes) else str(value.value)]
    if isinstance(value, ast.JoinedStr):
        return combined([texts_of(part) for part in value.values])
    if isinstance(value, ast.FormattedValue):
        return texts_of(value.value)
    if isinstance(value, ast.IfExp):
        return texts_of(value.body) + texts_of(value.orelse)
    if isinstance(value, ast.BoolOp):
        return [text for part in value.values[:6] for text in texts_of(part)]
    if isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Add, ast.Div)):
        return combined([texts_of(value.left), texts_of(value.right)], "/" if isinstance(value.op, ast.Div) else "")
    if isinstance(value, ast.Name):
        sources = values_of(value)
        own = mark(f"{value.id}@{declared_in(value)}")
        if is_parameter(value):
            return [own] + [text for source in sources[:MAX_TEXTS] for text in texts_of(source)]
        if len(sources) == 1 and id(sources[0]) not in iterated and value.id not in functions and value.id not in shared:
            return texts_of(sources[0])
        return [own]
    if isinstance(value, ast.Attribute):
        if dotted(value) == "sys.executable":
            return ["python3"]
        if isinstance(value.value, ast.Name) and value.value.id in ("self", "cls"):
            return [mark(f"{class_of.get(id(value))}.{value.attr}")]
        return [text + "." + value.attr for text in texts_of(value.value)]
    if isinstance(value, ast.Call):
        name = dotted(value.func) or ""
        args = [arg for arg in value.args if not isinstance(arg, ast.Starred)]
        if name in ("os.path.join", "pathlib.Path", "pathlib.PurePath") and args:
            return combined([texts_of(arg) for arg in args], "/")
        if name in SAME_TEXT and args:
            return texts_of(args[0])
        if isinstance(value.func, ast.Attribute):
            if value.func.attr == "joinpath":
                return combined([texts_of(part) for part in [value.func.value, *args]], "/")
            if value.func.attr in ("resolve", "absolute", "expanduser", "as_posix", "strip", "encode"):
                return texts_of(value.func.value)
        if name in PLACES or function_called(value) is not None:
            return [mark(name + "(" + ",".join(texts_of(arg)[0] for arg in args) + ")")]
    return [mark(f"@{getattr(value, 'lineno', 0)}:{getattr(value, 'col_offset', 0)}")]

def quoted(text):
    if re.fullmatch(r"[\w./:=@%+,\u27e6\u27e7-]+", text):
        return text
    return '"' + re.sub(r'(["\\$\x60])', r"\\\1", text) + '"'

def words_of(value, depth=0):
    """The program and arguments in a list, also when it is put together or has a name."""
    if depth > 6:
        return None
    if isinstance(value, (ast.List, ast.Tuple)):
        return [item.value if isinstance(item, ast.Starred) else item for item in value.elts]
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
        left = words_of(value.left, depth + 1)
        return left and left + (words_of(value.right, depth + 1) or [])
    if isinstance(value, ast.Name) and values_of(value) and not is_parameter(value):
        return words_of(values_of(value)[0], depth + 1)
    return None

def command_lines(words):
    return combined([[quoted(text) for text in texts_of(word)] for word in words], " ")

def flow_of(roots, into_functions=True):
    """
    Whether data is downloaded or decoded, and every call it went through.
    Without into_functions, a call of a function of this file is where data
    comes from, not what that function does.
    """
    how, calls, seen, pending = None, set(), set(), list(roots)
    while pending and len(seen) < 500:
        value = pending.pop()
        if id(value) in seen or isinstance(value, (ast.Lambda, ast.expr_context)):
            continue
        seen.add(id(value))
        if isinstance(value, ast.Name):
            pending.extend(values_of(value))
        elif isinstance(value, ast.Call):
            calls.add(id(value))
            name = dotted(value.func)
            # The address of a request is not what comes back from it.
            if name in HTTP_CALLS or name == "httpx.stream":
                how = "downloaded"
                continue
            if getattr(value.func, "attr", getattr(value.func, "id", "")) in DECODERS:
                how = how or "decoded"
            made = function_called(value)
            if made is not None:
                pending.extend(returns.get(made, []) if into_functions else [])
                continue
            pending.extend([*value.args, *(kw.value for kw in value.keywords)])
            if isinstance(value.func, ast.Attribute):
                pending.append(value.func.value)
        else:
            pending.extend(ast.iter_child_nodes(value))
    return how, calls

def is_read_mode(mode):
    return mode is None or re.fullmatch("r?[bt]?", text_of(mode) or "w") is not None

def opened_by(value, depth=0):
    """What names a file that is open for writing: its path, or the call that makes a temporary file."""
    if isinstance(value, ast.Name) and depth < 4:
        return next((path for path in (opened_by(source, depth + 1) for source in values_of(value)) if path is not None), None)
    if not isinstance(value, ast.Call):
        return None
    name, args = dotted(value.func) or "", value.args
    mode = next((kw.value for kw in value.keywords if kw.arg == "mode"), None)
    if name in OPENERS and args:
        return None if is_read_mode(args[1] if len(args) > 1 else mode) else args[0]
    if name == "tempfile.NamedTemporaryFile":
        return value
    if isinstance(value.func, ast.Attribute) and value.func.attr == "open" and not is_read_mode(args[0] if args else mode):
        return value.func.value
    return None

def path_of(opened):
    is_temporary = isinstance(opened, ast.Call) and dotted(opened.func) == "tempfile.NamedTemporaryFile"
    return [text + ".name" for text in texts_of(opened)] if is_temporary else texts_of(opened)

def archive_of(value, depth=0):
    """What an open archive was opened from: its path, or the file object it reads."""
    if isinstance(value, ast.Name) and depth < 4:
        return next((found for found in (archive_of(source, depth + 1) for source in values_of(value)) if found is not None), None)
    if not isinstance(value, ast.Call) or dotted(value.func) not in ("tarfile.open", "tarfile.TarFile", "zipfile.ZipFile"):
        return None
    return next((kw.value for kw in value.keywords if kw.arg in ("fileobj", "file", "name")), value.args[0] if value.args else None)

def written_by(path, data):
    """Which data goes to which path. A helper that is called with both writes each path its own data."""
    if path is None:
        return []
    if isinstance(path, ast.Name) and isinstance(data, ast.Name) and is_parameter(path) and is_parameter(data) and declared_in(path) == declared_in(data):
        paths, texts = values_of(path), values_of(data)
        if paths and len(paths) == len(texts):
            return list(zip(paths, texts))
    return [(path, data)]

def stops(statements):
    """Whether statements end what is going on: they raise, return, skip the rest or leave the process."""
    return any(
        isinstance(sub, (ast.Raise, ast.Return, ast.Continue)) or (isinstance(sub, ast.Call) and dotted(sub.func) in STOPPING_CALLS)
        for statement in statements for sub in ast.walk(statement)
    )

def hashed_in(condition):
    """What is hashed to answer a condition; nothing when no hash is involved."""
    hashed, is_hashed, seen, pending = [], False, set(), [condition]
    while pending and len(seen) < 600:
        value = pending.pop()
        if id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, ast.Name):
            pending.extend(values_of(value))
            for call in updates.get(value.id, []):
                hashed.extend(call.args)
        elif isinstance(value, ast.Call):
            if re.match(r"(?:hashlib\.|hmac\.compare_digest$)", dotted(value.func) or ""):
                is_hashed = True
                hashed.extend(value.args)
            made = function_called(value)
            if made is not None:
                hashed.extend(value.args)
                pending.extend(function_bodies.get(made, []))
        pending.extend(ast.iter_child_nodes(value))
    return hashed if is_hashed else []

def checked_things(working):
    """Files, and calls that data came through, whose hash or signature decides whether the code goes on."""
    files, calls = set(), set()
    used = {node.id for node in nodes_of(ast.Name)} | {node.attr for node in nodes_of(ast.Attribute)}
    unused = {scope for name, scopes in functions.items() if name not in used for scope in scopes} - working
    for node in nodes_of(ast.Assert, ast.If, ast.Call):
        # A check in a function that nobody calls checks nothing, unless the file is stored or started there too.
        if scope_of.get(id(node)) in unused:
            continue
        hashed = []
        if isinstance(node, ast.Assert) or (isinstance(node, ast.If) and (stops(node.body) or stops(node.orelse))):
            hashed = hashed_in(node.test)
        elif isinstance(node, ast.Call) and CHECKER.search(dotted(node.func) or "") and function_called(node) is None:
            hashed = node.args
        seen, pending = set(), list(hashed)
        while pending and len(seen) < 400:
            value = pending.pop()
            if id(value) in seen:
                continue
            seen.add(id(value))
            if isinstance(value, (ast.Name, ast.Attribute, ast.Call, ast.Constant, ast.BinOp)):
                files.update(texts_of(value))
                calls |= flow_of([value], False)[1]
            pending.extend(values_of(value) if isinstance(value, ast.Name) else ast.iter_child_nodes(value))
    return files, calls

def stored_steps():
    stores, streams, steps, started_in = [], [], [], set()
    for node in nodes_of(ast.Call):
        name, args, func = dotted(node.func) or "", node.args, node.func
        named = {kw.arg: kw.value for kw in node.keywords}
        method = func.attr if isinstance(func, ast.Attribute) else ""
        def step(kind, texts):
            started_in.add(scope_of.get(id(node)))
            steps.append({"kind": kind, "line": node.lineno, "column": node.col_offset + 1, "detail": name, "texts": texts})
        def unpack(archive, folder, members):
            how, through = flow_of([archive])
            targets = texts_of(folder) if folder is not None else [""]
            for target in targets:
                for source in texts_of(archive):
                    step("unpack", [source, target, *members])
                    steps[-1]["detail"] = ""
                if how:
                    streams.append((target, members, how, through, node))
        if name in ("urllib.request.urlretrieve", "wget.download"):
            path = args[1] if len(args) > 1 else named.get("filename", named.get("out"))
            if path is not None:
                stores.append((texts_of(path), "downloaded", {id(node)}, node))
        elif method in ("write", "writelines", "write_text", "write_bytes") and args:
            for path, data in written_by(func.value if method.startswith("write_") else opened_by(func.value), args[0]):
                stores.append((texts_of(path) if method.startswith("write_") else path_of(path), *flow_of([data]), node))
        elif name == "shutil.copyfileobj" and len(args) > 1:
            opened = opened_by(args[1])
            if opened is not None:
                stores.append((path_of(opened), *flow_of(args[:1]), node))
        elif name == "shutil.unpack_archive" and args:
            unpack(args[0], args[1] if len(args) > 1 else named.get("extract_dir"), [])
        elif method in ("extractall", "extract") and archive_of(func.value) is not None:
            at = 0 if method == "extractall" else 1
            member = text_of(args[0]) if at and args else None
            if not at or member:
                unpack(archive_of(func.value), args[at] if len(args) > at else named.get("path"), [member] if at else [])
        elif name in ("shutil.move", "shutil.copy", "shutil.copy2", "shutil.copyfile", "os.rename", "os.replace") and len(args) > 1:
            for source in texts_of(args[0]):
                for target in texts_of(args[1]):
                    step("move", [source, target])
        elif method in ("rename", "replace") and len(args) == 1:
            for source in texts_of(func.value):
                for target in texts_of(args[0]):
                    step("move", [source, target])
        elif name in SHELL_CALLS | SUBPROCESS_CALLS and args:
            words = words_of(args[0])
            step("start", texts_of(args[0]) if words is None else command_lines(words))
        elif STARTERS.match(name) and args:
            step("start", command_lines(args[:1] if name.startswith("os.") else args))
        elif name in ("runpy.run_path", "importlib.util.spec_from_file_location", "importlib.machinery.SourceFileLoader") and args:
            step("start", command_lines([args[0 if name == "runpy.run_path" or len(args) < 2 else 1]]))
    written = [store for store in stores if not store[1]]
    stores = [store for store in stores if store[1]]
    fetches = re.compile(r"\b(?:curl|wget|base64|iwr|xxd)\b")
    if not stores and not streams and not any(fetches.search(text) for step in steps for text in step["texts"]):
        return []
    for path, _, _, node in written:
        steps.append({"kind": "own", "line": node.lineno, "column": node.col_offset + 1, "detail": "", "texts": path})
    files, calls = checked_things({scope_of.get(id(store[3])) for store in stores} | {scope_of.get(id(stream[4])) for stream in streams} | started_in)
    for path, how, through, node in stores:
        if not through & calls:
            steps.append({"kind": "store", "line": node.lineno, "column": node.col_offset + 1, "detail": how, "texts": path})
    for target, members, how, through, node in streams:
        if not through & calls:
            steps.append({"kind": "unpack", "line": node.lineno, "column": node.col_offset + 1, "detail": how, "texts": ["", target, *members]})
    steps.append({"kind": "checked", "line": 1, "column": 1, "detail": "", "texts": sorted(files)})
    return steps
`;
