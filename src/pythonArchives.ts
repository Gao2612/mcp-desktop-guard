/**
 * The part of the Python helper that finds tar archives which are unpacked
 * without anything that keeps their files inside the folder. `zipfile` drops
 * leading slashes and `..` itself; `tarfile` does so only with a filter, which
 * is the default from Python 3.14 on. It uses the names that
 * `pythonAst.ts` and `pythonStoredCode.ts` define before it.
 */
export const PY_ARCHIVES = String.raw`
TAR_OPENERS = {"tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open", "tarfile.gzopen", "tarfile.bz2open", "tarfile.xzopen"}
CONTAINMENT = {"is_relative_to", "relative_to", "commonpath", "commonprefix"}
# A checking function that is imported is taken at its name.
CONTAINING_NAME = re.compile(r"(?:safe|within|inside|contain|travers|valid|check|verif|sanit|filter)", re.I)
blocks = [node for node in nodes if isinstance(node, (ast.With, ast.AsyncWith))]
held_by_block = {id(item.context_expr) for block in blocks for item in block.items}
annotations = {
    (id(node), arg.arg): arg.annotation for node in nodes if isinstance(node, FUNCTIONS)
    for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs] if arg.annotation
}

imported_names = {item.asname or item.name for node in nodes if isinstance(node, ast.ImportFrom) for item in node.names}
# What can hold a check or another way to unpack, by the function it is in.
by_scope = {}
for node in nodes:
    is_handed = isinstance(node, ast.Call) and any(isinstance(arg, ast.Name) for arg in node.args)
    if is_handed or isinstance(node, (ast.For, ast.AsyncFor, ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp, ast.Try, ast.If)):
        by_scope.setdefault(scope_of.get(id(node)), []).append(node)

def spans(node, line):
    return node.lineno <= line <= node.end_lineno

def archive_openers(value, line, depth=0):
    """The calls that may have opened an archive that is used on a line."""
    if depth > 6:
        return []
    if isinstance(value, ast.IfExp):
        choices = [value.body, value.orelse]
    elif isinstance(value, ast.Call) and dotted(value.func) == "contextlib.closing" and value.args:
        choices = value.args[:1]
    elif isinstance(value, ast.Call):
        return [value]
    elif isinstance(value, ast.Name):
        # "with ... as t" gives the name its value for the lines in the block, whatever other blocks do.
        around = [
            item.context_expr for block in blocks if spans(block, line) and scope_of.get(id(block)) == declared_in(value)
            for item in block.items if isinstance(item.optional_vars, ast.Name) and item.optional_vars.id == value.id
        ]
        sources = values_of(value)
        choices = [max(around, key=lambda source: source.lineno)] if around else [source for source in sources if id(source) not in held_by_block] or sources
    else:
        return []
    return [opener for choice in choices[:20] for opener in archive_openers(choice, getattr(choice, "lineno", line), depth + 1)]

def is_unfiltered(call):
    for kw in call.keywords:
        if kw.arg is None:
            return False
        if kw.arg == "filter":
            return any(
                isinstance(value, ast.Constant) and value.value in (None, "fully_trusted") or dotted(value) == "tarfile.fully_trusted_filter"
                for value in (values_of(kw.value) if isinstance(kw.value, ast.Name) and in_scope(kw.value) else [kw.value])
            )
    return True

def is_extraction(node):
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("extract", "extractall")

def mentions(value, names, depth=0):
    """Whether an expression is made from one of these names, directly or through a variable."""
    for sub in ast.walk(value):
        if isinstance(sub, ast.Name) and (sub.id in names or depth < 2 and any(mentions(source, names, depth + 1) for source in values_of(sub)[:20])):
            return True
    return False

def keeps_inside(statements, depth=0):
    """Whether code compares where an entry goes with the folder it belongs in."""
    parts = [sub for statement in statements for sub in ast.walk(statement)]
    attributes = {sub.attr for sub in parts if isinstance(sub, ast.Attribute)}
    if attributes & CONTAINMENT or any(text_of(sub) in ("..", "../") for sub in parts):
        return True
    if "startswith" in attributes and attributes & {"realpath", "abspath", "resolve", "normpath"}:
        return True
    for sub in parts:
        if isinstance(sub, ast.Call) and depth < 3:
            made = function_called(sub)
            if keeps_inside(function_bodies.get(made, []), depth + 1) if made is not None else is_named_check(sub):
                return True
    return False

def is_named_check(call):
    name = getattr(call.func, "id", None)
    return name is not None and name not in functions and name in imported_names and bool(CONTAINING_NAME.search(name))

def looks_at_entries(node, names):
    """Whether a loop or a comprehension goes over an archive and leaves out, or stops at, what does not belong."""
    if isinstance(node, (ast.For, ast.AsyncFor)):
        return mentions(node.iter, names) and any(decides(statement) for statement in node.body)
    generators = getattr(node, "generators", [])
    return any(mentions(part.iter, names) and keeps_inside(part.ifs) for part in generators)

def decides(statement):
    """Whether a statement in a loop over the entries makes something of where an entry goes."""
    for sub in ast.walk(statement):
        if isinstance(sub, (ast.If, ast.IfExp)) and keeps_inside([sub.test]):
            return True
        if isinstance(sub, ast.Assert) and keeps_inside([sub.test]):
            return True
        # relative_to() raises by itself; a helper may do the same.
        if isinstance(sub, ast.Attribute) and sub.attr == "relative_to":
            return True
        if isinstance(sub, ast.Expr) and isinstance(sub.value, ast.Call):
            made = function_called(sub.value)
            if made is not None and keeps_inside(function_bodies.get(made, [])) and any(isinstance(part, ast.Raise) for body in function_bodies.get(made, []) for part in ast.walk(body)):
                return True
            if made is None and is_named_check(sub.value):
                return True
    return False

first_checks = {}

def is_checked_by_hand(call, archive):
    """Whether something up to this line looks at where the entries go."""
    scope = scope_of.get(id(call))
    if (scope, archive.id) not in first_checks:
        lines = [node.lineno for node in by_scope.get(scope, []) if is_check(node, archive.id, scope)]
        first_checks[(scope, archive.id)] = min(lines, default=call.end_lineno + 1000000)
    return first_checks[(scope, archive.id)] <= call.end_lineno

def is_check(node, name, scope):
    if looks_at_entries(node, {name}):
        return True
    if not isinstance(node, ast.Call) or is_extraction(node):
        return False
    # check_entries(archive), members=safe_members(archive)
    handed = [index for index, arg in enumerate(node.args) if isinstance(arg, ast.Name) and arg.id == name]
    made = function_called(node)
    if not handed or made == scope:
        return False
    if made is None:
        return is_named_check(node)
    inside = {parameters[made][index] for index in handed if index < len(parameters[made])}
    return any(looks_at_entries(part, inside) for body in function_bodies.get(made, []) for part in ast.walk(body))

def passes_filter(call):
    return is_extraction(call) and any(kw.arg == "filter" for kw in call.keywords) and not is_unfiltered(call)

filtering_scopes = {scope_of.get(id(node)) for node in nodes if passes_filter(node)}

def is_fallback(call):
    """Whether this is for a Python without filters: the other way to go passes one."""
    if scope_of.get(id(call)) not in filtering_scopes:
        return False
    def filters(statements):
        return any(passes_filter(sub) for statement in statements for sub in ast.walk(statement))
    def holds(statements):
        return any(spans(statement, call.lineno) for statement in statements)
    for node in by_scope.get(scope_of.get(id(call)), []):
        if isinstance(node, ast.Try) and any(holds(handler.body) for handler in node.handlers) and filters(node.body):
            return True
        if isinstance(node, ast.If):
            if holds(node.body) and filters(node.orelse) or holds(node.orelse) and filters(node.body):
                return True
            if node.end_lineno < call.lineno and filters(node.body) and stops(node.body):
                return True
    return False

def opened_mode(opener):
    mode = opener.args[1] if len(opener.args) > 1 else next((kw.value for kw in opener.keywords if kw.arg == "mode"), None)
    return (text_of(mode) or "r") if mode is not None else "r"

tar_openers = [node for node in nodes if isinstance(node, ast.Call) and dotted(node.func) in TAR_OPENERS]
sets_filter = any(
    isinstance(target, ast.Attribute) and target.attr == "extraction_filter" and "fully_trusted" not in ast.dump(node.value)
    for node in nodes if isinstance(node, ast.Assign) for target in node.targets
)

known_archives = {}

def is_known_archive(opener):
    if id(opener) not in known_archives:
        known_archives[id(opener)] = is_own_or_hashed(opener)
    return known_archives[id(opener)]

def is_own_or_hashed(opener):
    """Whether the same function has just written the archive, or insists on its hash."""
    path = archive_of(opener)
    if path is None:
        return False
    written = [other for other in tar_openers if opened_mode(other)[:1] in ("w", "x", "a") and scope_of.get(id(other)) == scope_of.get(id(opener)) and other.lineno < opener.lineno]
    if any(ast.dump(archive_of(other)) == ast.dump(path) for other in written if archive_of(other) is not None):
        return True
    return bool(set(texts_of(path)) & checked_things({scope_of.get(id(opener))})[0])

def unpacks_unchecked_tar(call):
    if not is_extraction(call) or sets_filter or not is_unfiltered(call):
        return False
    archive = call.func.value
    openers = [opener for opener in archive_openers(archive, call.lineno) if dotted(opener.func) in TAR_OPENERS]
    if not openers:
        # "def unpack(archive: tarfile.TarFile)": where it comes from is not in view, but what it is.
        if not isinstance(archive, ast.Name) or dotted(annotations.get((declared_in(archive), archive.id))) not in ("tarfile.TarFile", "tarfile.open"):
            return False
    if isinstance(archive, ast.Name) and is_checked_by_hand(call, archive):
        return False
    return not is_fallback(call) and not (openers and all(map(is_known_archive, openers)))
`;
