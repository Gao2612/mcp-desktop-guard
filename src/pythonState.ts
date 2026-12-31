/**
 * The part of the Python helper that finds OAuth callbacks which look the
 * `state` they were given up and turn the request away when nothing is stored
 * for it. Reading, requiring or logging a `state` does not count, as in
 * `storedState.ts` for JavaScript, nor does a check that not every request passes
 * before its code is traded, or one in another function. It uses the names that
 * `pythonAst.ts` and `pythonStoredCode.ts` define before it.
 */
export const PY_STATE = String.raw`
LOOKUP = re.compile(r"(?:get|take|find|load|consume|pop|lookup|fetch|read|verify|validate)(?![a-z])")
REQUEST_VALUES = re.compile(r"(?:^|\.)(?:args|values|query_params|query|GET|params)$")
# What a request brings along is not a store.
FROM_REQUEST = re.compile(r"(?:^|\.)(?:args|values|query_params|query|GET|POST|params|form|json|headers|data)$")
STORES = re.compile(r"(?:set|setdefault|put|save|store|add|update|insert|append)(?![a-z])")
TRADES = re.compile(r"token|exchange|authorize_access", re.I)
LOGS = re.compile(r"(?:^|[._])(?:log|logger|logging|print)(?:$|\.)|^(?:len|bool|isinstance)$")

def is_given(value, key):
    """request.args.get("state"), request.query_params["state"]"""
    if isinstance(value, ast.Call):
        return isinstance(value.func, ast.Attribute) and value.func.attr == "get" and bool(value.args) and text_of(value.args[0]) == key and REQUEST_VALUES.search(dotted(value.func.value) or "") is not None
    return isinstance(value, ast.Subscript) and key_text(value) == key and REQUEST_VALUES.search(dotted(value.value) or "") is not None

def is_nothing(value):
    """None, False, "", 0, {} and the like"""
    return isinstance(value, ast.Constant) and not value.value or isinstance(value, (ast.List, ast.Tuple)) and not value.elts or isinstance(value, ast.Dict) and not value.keys

def is_none(value):
    return isinstance(value, ast.Constant) and value.value is None

def position(node):
    return node.lineno, node.col_offset

def is_store(value):
    return FROM_REQUEST.search(dotted(value) or "") is None and not isinstance(value, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.Constant, ast.JoinedStr))

class Callback:
    """A function that reads the code of a login from its request."""

    def __init__(self, function):
        self.function, self.known = function, {}
        self.own = [node for node in ast.walk(function) if scope_of.get(id(node)) == id(function)]
        # What each name is given and where; None for a value that is not known.
        self.given, simple = {}, set()
        for node in self.own:
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if isinstance(target, ast.Name):
                        simple.add(id(target))
                        self.given.setdefault(target.id, []).append((position(target), node.value))
        for node in self.own:
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and id(node) not in simple:
                self.given.setdefault(node.id, []).append((position(node), None))
            for name in (getattr(node, "asname", None) or getattr(node, "name", None), getattr(node, "rest", None)):
                if isinstance(name, str):
                    self.given.setdefault(name, []).append(((getattr(node, "lineno", 0), getattr(node, "col_offset", 0)), None))
        # Where each step stands: what it is in, the block and the place there.
        self.places = {
            id(step): (parent, block, place)
            for parent in [function, *self.own]
            for block in (getattr(parent, field, None) for field in ("body", "orelse", "finalbody")) if isinstance(block, list)
            for place, step in enumerate(block)
        }

    def is_always(self, name, place, kind):
        """Whether every value a name was given before a place is of one kind or nothing at all: a "state", a "login", or a "login or None"."""
        if (name, kind) not in self.known:
            right, wrong = [], []
            for at, value in self.given.get(name, []):
                if value is not None and (is_given(value, "state") if kind == "state" else self.looked_up(value, kind == "login")):
                    right.append(at)
                elif value is None or not (is_none(value) if kind == "login or None" else is_nothing(value)):
                    wrong.append(at)
            self.known[(name, kind)] = min(right, default=None), min(wrong, default=None)
        right, wrong = self.known[(name, kind)]
        return name not in shared and right is not None and right < place and (wrong is None or wrong >= place)

    def is_state(self, value, place):
        return isinstance(value, ast.Name) and self.is_always(value.id, place, "state") or value is not None and is_given(value, "state")

    def looked_up(self, value, or_empty):
        """Whether a value is what a store holds under the state and nothing if there is none: store.get(state), logins.pop(state, None)."""
        if isinstance(value, ast.IfExp):
            return (is_nothing(value.orelse) if or_empty else is_none(value.orelse)) and self.looked_up(value.body, or_empty)
        if isinstance(value, ast.Await):
            value = value.value
        if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute) or not LOOKUP.match(value.func.attr) or not is_store(value.func.value) or is_given(value, "state"):
            return False
        keys = [kw.value for kw in value.keywords if kw.arg in ("key", "state", "id")]
        first, *others = [*value.args, *keys] or [None]
        others += [kw.value for kw in value.keywords if kw.arg is None or re.search("default|fallback|missing", kw.arg)]
        is_plain = value.func.attr in ("get", "pop")
        for other in others:
            if not is_none(other) and not (or_empty and is_nothing(other)) and (is_plain or not isinstance(other, (ast.Name, ast.Attribute))):
                return False
        return self.is_state(first, position(value)) and not self.is_stored(position(value))

    def is_stored(self, place):
        """Whether the function itself puts something under the state before it looks there."""
        if "stored" not in self.known:
            self.known["stored"] = min((position(node) for node in self.own if self.stores_state(node)), default=None)
        return self.known["stored"] is not None and self.known["stored"] < place

    def stores_state(self, node):
        if isinstance(node, ast.Subscript):
            return isinstance(node.ctx, ast.Store) and self.is_state(node.slice, position(node))
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or not STORES.match(node.func.attr):
            return False
        items = [*node.args, *(kw.value for kw in node.keywords)]
        return any(self.is_state(item, position(node)) for item in [*items, *(key for item in items if isinstance(item, ast.Dict) for key in item.keys)])

    def without_login(self, test):
        """What a condition comes to if nothing is stored for the state, whatever else holds: "not login or expired" is true then, "login and fresh" false. None if that depends on more."""
        if isinstance(test, ast.BoolOp):
            settles = isinstance(test.op, ast.Or)
            sides = [self.without_login(value) for value in test.values]
            return settles if settles in sides else None if None in sides else not settles
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            answer = self.without_login(test.operand)
            return None if answer is None else not answer
        if isinstance(test, ast.Name):
            return False if self.is_always(test.id, position(test), "login") else None
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            return None
        op, other = test.ops[0], test.comparators[0]
        if isinstance(op, (ast.In, ast.NotIn)):
            return isinstance(op, ast.NotIn) if self.is_state(test.left, position(test)) and is_store(other) and not self.is_stored(position(test)) else None
        if not isinstance(op, (ast.Is, ast.Eq, ast.IsNot, ast.NotEq)) or not isinstance(test.left, ast.Name) or not is_none(other):
            return None
        return isinstance(op, (ast.Is, ast.Eq)) if self.is_always(test.left.id, position(test), "login or None") else None

    def trades(self):
        """The places that may trade the code: calls that are given it, or are named after a token, and what it is kept in. None if they cannot be told."""
        names, waiting = set(), []
        for name, values in self.given.items():
            waiting += [(name, value) for _, value in values if value is not None]
        for node in self.own:
            if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and node.value is not None:
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    waiting += [(item.id, node.value) for item in ast.walk(target) if isinstance(item, ast.Name)]
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                waiting += [(item.id, node.iter) for item in ast.walk(node.target) if isinstance(item, ast.Name)]
        def holds_code(value):
            return any(isinstance(item, ast.Name) and item.id in names or is_given(item, "code") for item in ast.walk(value))
        for _ in range(12):
            more = {name for name, value in waiting if name not in names and holds_code(value)}
            if not more:
                break
            names |= more
        else:
            return None
        # Kept in an object, where a call that is not given it can find it.
        found = [node for node in self.own if isinstance(node, ast.Assign) and holds_code(node.value) and any(isinstance(target, ast.Attribute) for target in node.targets)]
        for node in ast.walk(self.function):
            if isinstance(node, ast.Call) and not is_given(node, "code") and not LOGS.search(dotted(node.func) or ""):
                if TRADES.search((dotted(node.func) or "").rpartition(".")[2]) or any(holds_code(item) for item in [*node.args, *(kw.value for kw in node.keywords)]):
                    found.append(node)
        return found

    def is_checked(self):
        """Whether each request passes a check of its state before its code is traded."""
        trades = self.trades()
        if not trades:
            return False
        first, last = min(map(position, trades)), max(map(position, trades))
        for step in self.own:
            answer = self.without_login(step.test) if isinstance(step, ast.If) else None
            if answer is None:
                continue
            without, within = (step.body, step.orelse) if answer else (step.orelse, step.body)
            if within and position(within[0]) <= first and last < (within[-1].end_lineno, within[-1].end_col_offset):
                return True
            if not without or not isinstance(without[-1], (ast.Return, ast.Raise)):
                continue
            leaves = isinstance(without[-1], ast.Return)
            while id(step) in self.places:
                around, block, place = self.places[id(step)]
                if place + 1 < len(block) and position(block[place + 1]) <= first and last < (block[-1].end_lineno, block[-1].end_col_offset):
                    return True
                if self.goes_on(step, around, leaves):
                    step = around
                else:
                    break
        return False

    def goes_on(self, step, around, leaves):
        """Whether whoever gets past a node has gone through the block this step is in."""
        gone = (ast.Return, ast.Raise)
        if isinstance(around, ast.If):
            other = around.body if step in around.orelse else around.orelse
            return bool(other) and isinstance(other[-1], gone)
        if isinstance(around, ast.Try):
            return step in around.finalbody or step in around.body and not around.orelse and all(isinstance(handler.body[-1], gone) for handler in around.handlers)
        return leaves and isinstance(around, (ast.With, ast.AsyncWith)) and "suppress" not in ast.dump(around.items[0])

def checked_codes():
    """The places where a function reads a code that it trades only for a state it knows."""
    reads = {}
    for node in nodes_of(ast.Call):
        if is_given(node, "code"):
            reads.setdefault(scope_of.get(id(node)), []).append(node)
    if not reads:
        return []
    return [read for function in nodes_of(ast.FunctionDef, ast.AsyncFunctionDef) if id(function) in reads and Callback(function).is_checked() for read in reads[id(function)]]
`;
