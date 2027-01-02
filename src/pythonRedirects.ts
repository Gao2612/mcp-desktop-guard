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
IS = {"is", "are", "in", "has", "check"}
DEMANDS = {"assert", "ensure", "validate", "verify", "require", "check"}
REFUSES = {"reject", "block", "deny", "refuse", "throw", "prevent", "guard"}
PRIVATE_WORDS = {"private", "loopback", "link", "linklocal", "reserved", "metadata", "internal", "blocked", "unsafe", "local", "localhost", "lan", "bad", "forbidden", "denied"}
PUBLIC_WORDS = {"public", "safe", "external", "global", "allowed", "valid"}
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
    while parts and (parts[0] in ADDRESS_PARTS or parts[0] in PRIVATE_KINDS):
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

def said_by(name):
    """What a name does, and 1 if it speaks of private addresses, -1 of public ones: is_not_private, assert_public_url."""
    words = [word for word in re.split(r"[_\W]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()) if word]
    at = next((place for place, word in enumerate(words) if word in PRIVATE_WORDS | PUBLIC_WORDS), None)
    if at is None:
        return words[0] if words else "", 0
    side = 1 if words[at] in PRIVATE_WORDS else -1
    return words[0], -side if {"not", "non", "no"} & set(words[:at]) else side

def keeps_out(name):
    """Whether a check by this name lets nobody past with a private address; require_loopback lets nobody past without one."""
    if PRIVATE_CHECK.search(name) is None:
        return False
    verb, side = said_by(name)
    return "ssrf" in name.lower() or verb in DEMANDS and side == -1 or verb in REFUSES and side != -1 or verb == "guard" and side != 0

def one_side(sides):
    """What all agree on that say something."""
    sides = set(sides) - {0}
    return sides.pop() if len(sides) == 1 else 0

class Checkers:
    """What the functions of a file say about private addresses."""

    def __init__(self, ranges, given):
        self.ranges, self.given, self.known, self.behind = ranges, given, {}, {}
        self.bodies, self.depth = {}, 0
        for function in nodes_of(ast.FunctionDef, ast.AsyncFunctionDef):
            self.bodies.setdefault(function.name, []).append(function)

    def names_in(self, value):
        return made_from(value, self.given.get(outermost(value), {}))

    def side_of(self, test, depth=0):
        """1 if a condition is true for a private address, -1 if for a public one, whatever else it asks; 0 if neither is known."""
        if depth > 20:
            return 0
        again = lambda value: self.side_of(value, depth + 1)
        if isinstance(test, (ast.Await, ast.NamedExpr)):
            return again(test.value)
        if isinstance(test, ast.UnaryOp):
            return -again(test.operand) if isinstance(test.op, ast.Not) else 0
        if isinstance(test, ast.BoolOp):
            return one_side(map(again, test.values))
        if isinstance(test, ast.Attribute):
            return (-1 if test.attr == "is_global" else 1) if test.attr in PRIVATE_KINDS else 0
        if isinstance(test, ast.Name):
            values = self.given.get(outermost(test), {}).get(test.id, [])
            return again(values[0]) if len(values) == 1 else 0
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, other = test.ops[0], test.comparators[0]
            is_unlike = isinstance(op, (ast.NotEq, ast.NotIn, ast.IsNot))
            if isinstance(other, ast.Constant) and (other.value is None or other.value in (True, False)):
                is_more = isinstance(op, ast.Gt)
                return again(test.left) if (other.value is True or is_more) != is_unlike else -again(test.left)
            return (-1 if is_unlike else 1) if isinstance(op, (ast.Eq, ast.In, ast.NotEq, ast.NotIn)) and self.has_range(test) else 0
        if isinstance(test, ast.Call):
            name = called_name(test)
            if name in ("any", "all", "bool") and test.args:
                value = test.args[0]
                return one_side(map(again, [value.elt, *(item for part in value.generators for item in part.ifs)])) if isinstance(value, (ast.GeneratorExp, ast.ListComp)) else again(value)
            side = self.learn(name)[1]
            verb, said = said_by(name)
            if side or PRIVATE_CHECK.search(name) and verb in IS and said:
                return side or said
            return 1 if name not in self.bodies and self.has_range(test) else 0
        return 0

    def has_range(self, value):
        return any(PRIVATE_RANGE.search(text_of(item) or "") for item in ast.walk(value)) or bool(self.ranges) and bool(self.names_in(value) & self.ranges)

    def learn(self, name):
        """Whether calling a function of this file ends the work on a private address, and what it means if it answers with yes."""
        if name not in self.known:
            # For one that calls itself.
            self.known[name] = (False, 0)
            functions = [function for function in self.bodies.get(name, []) if function.end_lineno - function.lineno < 400]
            if functions and self.depth < 20:
                self.depth += 1
                self.known[name] = (any([self.look(function) for function in functions]), one_side(map(self.answers, functions)))
                self.depth -= 1
        return self.known[name]

    def answers(self, function):
        """What it means if a function answers with yes."""
        sides, waiting = [], list(function.body)
        while waiting:
            node = waiting.pop()
            if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
                continue
            if isinstance(node, ast.Return) and node.value:
                sides.append(self.side_of(node.value))
            if isinstance(node, ast.If):
                side = self.side_of(node.test)
                for branch, sign in ((node.body, side), (node.orelse, -side)):
                    last = branch[-1] if branch else None
                    if isinstance(last, ast.Return) and isinstance(last.value, ast.Constant) and isinstance(last.value.value, bool):
                        sides.append(sign if last.value.value else -sign)
            waiting += [item for item in ast.iter_child_nodes(node) if not isinstance(item, ast.expr)]
        return one_side(sides)

    def look(self, root):
        """Notes the places that are only reached with an address that is not private. Says whether a check in there raises."""
        raises = False
        end = (root.end_lineno, root.end_col_offset) if hasattr(root, "end_lineno") else (float("inf"), 0)
        # Each node with how far a check holds there that raises, returns or goes on with the loop.
        waiting = [(root, end, end, end)]
        while waiting:
            node, to_raise, to_return, to_loop = waiting.pop()
            place = (getattr(node, "end_lineno", 0), getattr(node, "end_col_offset", 0))
            if isinstance(node, FUNCTIONS):
                to_return = place
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                to_loop = place
            held = {"raise": to_raise, "return": to_return, "loop": to_loop}
            if isinstance(node, ast.Call) and (keeps_out(called_name(node)) or self.learn(called_name(node))[0]):
                self.note([*node.args, *(kw.value for kw in node.keywords)], place, to_raise)
                raises = True
            elif isinstance(node, ast.Assert) and self.side_of(node.test) == -1:
                self.note([node.test], place, to_raise)
                raises = True
            elif isinstance(node, (ast.If, ast.IfExp)):
                side = self.side_of(node.test)
                bodies = [part if isinstance(part, list) else [part] for part in (node.body, node.orelse)]
                within, without = bodies if side == 1 else bodies[::-1]
                if side and without:
                    self.note([node.test], (without[0].lineno, without[0].col_offset), (without[-1].end_lineno, without[-1].end_col_offset))
                way = leaves_by(within) if side and isinstance(node, ast.If) else None
                if way:
                    self.note([node.test], place, held[way])
                    raises = raises or way == "raise"
            elif isinstance(node, ast.BoolOp):
                # is_public_host(host) and requests.get(url)
                for part in node.values[:-1]:
                    if self.side_of(part) == (1 if isinstance(node.op, ast.Or) else -1):
                        self.note([part], (part.end_lineno, part.end_col_offset), place)
            caught = isinstance(node, ast.Try) and node.handlers and not all(leaves_by(handler.body) for handler in node.handlers)
            for field, value in ast.iter_fields(node):
                for child in value if isinstance(value, list) else [value]:
                    if isinstance(child, ast.AST):
                        ends_here = caught and field == "body"
                        waiting.append((child, (value[-1].end_lineno, value[-1].end_col_offset) if ends_here else to_raise, to_return, to_loop))
        return raises

    def note(self, checked, first, last):
        for value in checked:
            around = outermost(value)
            for name in self.names_in(value):
                places = self.behind.setdefault((around, name), [])
                if len(places) < 200 and not any(start <= first and last <= end for start, end in places):
                    places.append((first, last))

def leaves_by(body):
    """How a block ends if nothing gets past it."""
    last = body[-1] if body else None
    if isinstance(last, ast.Raise):
        return "raise"
    if isinstance(last, ast.Return):
        return "return"
    if isinstance(last, (ast.Continue, ast.Break)):
        return "loop"
    if isinstance(last, ast.If):
        ways = [leaves_by(last.body), leaves_by(last.orelse)]
        return None if None in ways else min(ways, key=("loop", "return", "raise").index)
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
    checkers = Checkers(ranges, given)
    checkers.look(tree)
    # Requests whose answer is asked where it came from: page = requests.get(url) and check(page.url).
    values = [value for around, name in checkers.behind if name.endswith(".url") for value in given.get(around, {}).get(name.rpartition(".")[0], [])]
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
        address = host_in(address, given.get(around, {})) if address is not None and id(call) not in looked_at else None
        start = (call.lineno, call.col_offset)
        if address is not None and any(first <= start < last for name in made_from(address, given.get(around, {})) for first, last in checkers.behind.get((around, name), [])):
            found.append(call)
    return found
`;
