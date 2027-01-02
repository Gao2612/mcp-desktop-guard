/**
 * The part of the Python helper that finds requests which follow redirects past a
 * check for private networks. `followedRedirects.ts` is the same for JavaScript.
 * It uses the names that `pythonAst.ts` and `pythonHosts.ts` define before it.
 */
export const PY_REDIRECTS = String.raw`
PRIVATE_CHECK = re.compile(
    r"ssrf|^_?(?:is|are|in|has)\w*(?:private|loopback|link_?local|reserved|metadata|internal|blocked|unsafe|public)\w*(?:ip|addr|host|network|range|target|dest)|^_?(?:is|are|has)_?(?:private|loopback)\w*ur[li]"
    r"|^_?(?:assert|ensure|validate|check|verify|guard|reject|block|deny|require|refuse|throw|prevent)\w*(?:private|public|internal|loopback|unsafe)", re.I)
# How the ipaddress module says it, and how it is written in a comparison.
PRIVATE_KINDS = {"is_private", "is_global", "is_loopback", "is_link_local", "is_reserved"}
PRIVATE_RANGE = re.compile(r"169\\?\.254|192\\?\.168|^\^?\(?10\\?\.")
ADDRESS_PARTS = {"hostname", "netloc", "host", "scheme", "port", "path", "geturl", "ip", "address"}
REQUEST_METHODS = {"get", "post", "put", "patch", "delete", "options", "request", "stream"}
# A request of theirs follows redirects, or only if it is told to.
CLIENTS = {
    "requests": True, "requests.Session": True, "requests.session": True, "aiohttp.ClientSession": True, "aiohttp.request": True,
    "httpx": False, "httpx.Client": False, "httpx.AsyncClient": False, "urllib.request.urlopen": True
}
# Whoever brings these checks each address that is asked for.
CHECKS_EACH = {"transport", "connector", "event_hooks", "mounts"}
HANDLED_IN_FILE = {"mount", "max_redirects", "history", "build_opener", "install_opener", "HTTPRedirectHandler", "redirect_request", "rebuild_auth"}

def outermost(node):
    scope, found = scope_of.get(id(node)), None
    while scope is not None:
        scope, found = outer[scope], scope
    return found

def chain_of(node):
    """options.link or options["link"] as text, without the parts that an address has, and the name it starts with."""
    parts = []
    while not isinstance(node, ast.Name):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            # One entry of a list stands for the list.
            if isinstance(node.slice.value, str):
                parts.append(node.slice.value)
        else:
            return None
        node = node.value
    while parts and parts[0] in ADDRESS_PARTS:
        parts.pop(0)
    return node, ".".join([node.id, *reversed(parts)])

def made_from(value, taken):
    """What a value is made from: url for urlparse(url).hostname, and for each address that was looked up for it."""
    names, waiting, steps = set(), [value], 0
    while waiting and steps < 60:
        node, steps = waiting.pop(0), steps + 1
        if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
            chain = chain_of(node)
            if chain is None:
                waiting.append(node.value)
                continue
            root, text = chain
            if text in names:
                continue
            names.add(text)
            if text == root.id:
                waiting += taken.get(root.id, [])
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and not isinstance(node.func.value, ast.Name) or isinstance(node.func, ast.Attribute) and node.func.value.id not in origins:
                waiting.append(node.func.value)
            waiting += [*node.args, *(kw.value for kw in node.keywords)]
        elif not isinstance(node, ast.Lambda):
            waiting += ast.iter_child_nodes(node)
    return names

parameter_names = {name for names in all_parameters.values() for name in names}

def host_in(value, taken, depth=0):
    """The part of an address that decides its host; None if that is fixed, as in f"https://api.example.com/{ip}"."""
    while True:
        if isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Add, ast.Mod)):
            value = value.left
        elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "format":
            value = value.func.value
        else:
            break
    if isinstance(value, ast.JoinedStr) and value.values:
        first = value.values[0]
        if isinstance(first, ast.FormattedValue):
            return host_in(first.value, taken, depth)
        return None if re.match(r"[a-z][a-z0-9+.-]*://[^/?#]+[/?#]", text_of(first) or "", re.I) else value
    if text_of(value) is not None:
        return None
    if isinstance(value, ast.Name) and depth < 5:
        made = taken.get(value.id) or ([] if value.id in parameter_names else assigned.get((None, value.id), []))
        if made and all(host_in(item, taken, depth + 1) is None for item in made[:5]):
            return None
    return value

def client_of(call):
    """Whether a request follows redirects by itself, with the call that made its client; None for anything else."""
    func = call.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.attr in REQUEST_METHODS:
        made = [value for value in values_of(func.value) if isinstance(value, ast.Call)]
        if made:
            name = dotted(made[0].func) if len(made) == 1 else None
            return (CLIENTS[name], made[0]) if name in CLIENTS else None
    name = dotted(func) or ""
    module, _, method = name.rpartition(".")
    if name in ("urllib.request.urlopen", "aiohttp.request"):
        return CLIENTS[name], None
    return (CLIENTS[module], None) if module in ("requests", "httpx") and method in REQUEST_METHODS else None

def option(call, *names):
    """Whether an option is on; None if it is not given, "unknown" if that cannot be told."""
    for kw in call.keywords if call else []:
        if kw.arg is None:
            return "unknown"
        if kw.arg in names:
            return kw.value.value if isinstance(kw.value, ast.Constant) else "unknown"
    return None

def followed_redirects():
    requests = [(call, client) for call, client in ((call, client_of(call)) for call in nodes_of(ast.Call)) if client]
    if not requests or any(node.attr in HANDLED_IN_FILE for node in nodes_of(ast.Attribute)) or any(name.rpartition(".")[2] in HANDLED_IN_FILE for name in origins.values()):
        return []
    # What each name is given in a function, whatever is inside it included.
    given = {}
    for node in nodes_of(ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.For, ast.AsyncFor, ast.comprehension):
        value = node.iter if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) else node.value
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            for name in ast.walk(target) if value else []:
                if isinstance(name, ast.Name):
                    given.setdefault(outermost(target), {}).setdefault(name.id, []).append(value)
    # BLOCKED = ["169.254.169.254", ...], and what is made from it.
    lists = {name: values[0] for (scope, name), values in assigned.items() if scope is None and len(values) == 1 and not isinstance(values[0], (ast.Constant, ast.Lambda))}
    ranges = {name for name, value in lists.items() if any(PRIVATE_RANGE.search(text_of(item) or "") for item in ast.walk(value))}
    ranges |= {name for name, value in lists.items() if ranges and any(isinstance(item, ast.Name) and item.id in ranges for item in ast.walk(value))}
    # Functions of this file that look for private networks themselves.
    checkers = {name for name in functions if PRIVATE_CHECK.search(name)}
    looks = []
    for node in nodes_of(ast.Attribute, ast.Call, ast.Constant):
        if isinstance(node, ast.Attribute) and node.attr in PRIVATE_KINDS or isinstance(node, ast.Constant) and PRIVATE_RANGE.search(text_of(node) or ""):
            looks.append(node)
        elif isinstance(node, ast.Call) and PRIVATE_CHECK.search(called_name(node)):
            looks.append(node)
    looks += [node for node in nodes_of(ast.Name) if node.id in ranges] if ranges else []
    inside = {outermost(node) for node in looks if not isinstance(node, ast.Call)} - {None}
    checkers |= {name for name, places in functions.items() if any(place in inside for place in places)}
    checks, answers = {}, set()
    for node in nodes_of(ast.Attribute, ast.Call, ast.If):
        if isinstance(node, ast.Attribute):
            checked = [node.value] if node.attr in PRIVATE_KINDS else []
        elif isinstance(node, ast.Call):
            checked = node.args if PRIVATE_CHECK.search(called_name(node)) or isinstance(node.func, (ast.Name, ast.Attribute)) and called_name(node) in checkers else []
        else:
            leaves = node.body and isinstance(node.body[-1], (ast.Raise, ast.Return, ast.Continue))
            checked = [node.test] if leaves and (any(PRIVATE_RANGE.search(text_of(item) or "") for item in ast.walk(node.test)) or ranges and made_from(node.test, given.get(outermost(node), {})) & ranges) else []
        for value in checked:
            around = outermost(node)
            for name in made_from(value, given.get(around, {})):
                first = checks.setdefault(around, {})
                first[name] = min(first.get(name, (node.lineno, node.col_offset)), (node.lineno, node.col_offset))
                if name.endswith(".url"):
                    answers.add((around, name.rpartition(".")[0]))
    # Requests whose answer is asked where it came from: page = requests.get(url) and check(page.url).
    values = [value for around, name in answers for value in given.get(around, {}).get(name, [])]
    looked_at = {id(value.value if isinstance(value, ast.Await) else value) for value in values}
    found = []
    for call, (follows, made) in requests:
        around = outermost(call)
        own = option(call, "allow_redirects", "follow_redirects")
        setting = own if own is not None else option(made, "follow_redirects")
        if setting == "unknown" or not (follows if setting is None else setting) or any(kw.arg in CHECKS_EACH for kw in [*call.keywords, *(made.keywords if made else [])]):
            continue
        place = 1 if called_name(call) in ("request", "stream") else 0
        address = next((kw.value for kw in call.keywords if kw.arg == "url"), call.args[place] if len(call.args) > place else None)
        known = checks.get(around)
        if address is None or not known or id(call) in looked_at:
            continue
        address = host_in(address, given.get(around, {}))
        if address is not None and any(known.get(name, (call.lineno + 1, 0)) < (call.lineno, call.col_offset) for name in made_from(address, given.get(around, {}))):
            found.append(call)
    return found
`;
