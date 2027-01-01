/**
 * The part of the Python helper that finds where a `state` is compared with a
 * value that differs from login to login, or handed to something that does so.
 * It asks the same as `checksState` for JavaScript. It uses the names that
 * `pythonAst.ts`, `pythonStoredCode.ts` and `pythonState.ts` define before it.
 */
export const PY_STATE_CHECKS = String.raw`
STATE_NAME = re.compile(r"state$", re.I)
# How far something is, not who asked for it.
OTHER_STATE = re.compile(r"^(?:ready|connection|network|loading)_?state$", re.I)
STATE_CHECK = re.compile(r"(?:^|_)(?:verify|validate|check|assert|ensure|match|compare|consume)_(?:oauth2?_|csrf_|auth_|login_|request_|returned_|callback_)?state$|^_*(?:is_)?valid_(?:oauth2?_)?state$|^_*(?:is_)?state_(?:is_)?valid$", re.I)
SAME = re.compile(r"^(?:compare_digest|constant_time_compare|safe_str_cmp|unsign|verify|decrypt)$")
# Calls that say whether two values are the same, and do nothing else about it.
TELLS = re.compile(r"^(?:compare_digest|constant_time_compare|safe_str_cmp)$")
SIGNED = re.compile(r"^(?:loads|decode)$")
PLAIN_READERS = re.compile(r"(?:^|\.)(?:json|orjson|ujson|simplejson|pickle|yaml|base64|codecs|ast)(?:$|\.)")
# Libraries that are told the state to expect, or keep it themselves.
EXPECTS = re.compile(r"^(?:Flow|\w*OAuth2(?:Session|Client)|from_client_\w+|fetch_token|authorization_response)$")
CHECKS_ITSELF = re.compile(r"by_auth_code_flow$|^authorize_access_token$")
CODE_TRADES = re.compile(r"exchange|authorization_code|^_*(?:get|fetch|request|obtain)_(?:access_)?tokens?(?![a-z])", re.I)
PREPARES = re.compile(r"^(?:update|append|add|dict|str|setdefault|urlencode|dumps|encode|format)$")
REMARKS = re.compile(r"(?:^|[._])(?:log|logger|logging|print|warn)(?:$|\.)")

def last_name(call):
    func = call.func
    return func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""

def arguments(call):
    return [*call.args, *(kw.value for kw in call.keywords)]

def plain(value):
    """state or "", str(state), state.encode()"""
    while True:
        if isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or):
            value = value.values[0]
        elif isinstance(value, ast.Await):
            value = value.value
        elif isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "str" and len(value.args) == 1:
            value = value.args[0]
        elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr in ("encode", "decode", "strip") and not REQUEST_VALUES.search(dotted(value.func.value) or ""):
            value = value.func.value
        else:
            return value

def called(value):
    """What a value goes by: state, self.state, session["state"], session.pop("state", None)."""
    if isinstance(value, ast.Name):
        return value.id
    if isinstance(value, ast.Attribute):
        return value.attr
    if isinstance(value, ast.Subscript):
        return key_text(value) or ""
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr in ("get", "pop", "get_cookie", "get_secure_cookie", "get_signed_cookie") and value.args:
        return text_of(value.args[0]) or ""
    return ""

def known_as(value):
    """The same thing however it is read: session["state"], session.get("state"), session.pop("state", None)."""
    value = plain(value)
    if isinstance(value, ast.Subscript) and key_text(value) is not None:
        return ast.dump(value.value) + " has " + key_text(value)
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr in ("get", "pop") and value.args and text_of(value.args[0]) is not None:
        return ast.dump(value.func.value) + " has " + text_of(value.args[0])
    return ast.dump(value)

def is_fixed(value):
    if isinstance(value, ast.Attribute):
        return isinstance(value.value, ast.Name) and value.value.id[:1].isupper() and value.attr[:1].isupper()
    return isinstance(value, (ast.Constant, ast.UnaryOp))

def settled_without(test, result):
    """The values that settle a condition by being missing: each of them makes "not a or not b" true, and "a and b" false."""
    if isinstance(test, ast.BoolOp):
        # One part is enough for an "or" to be true and for an "and" to be false.
        if result == isinstance(test.op, ast.Or):
            return {name for value in test.values for name in settled_without(value, result)}
        common = settled_without(test.values[0], result)
        for value in test.values[1:]:
            if not common:
                break
            common = common & settled_without(value, result)
        return common
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return settled_without(test.operand, not result)
    # all([code, state])
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "all" and test.args and isinstance(test.args[0], (ast.List, ast.Tuple)):
        return set() if result else {name for item in test.args[0].elts for name in settled_without(item, False)}
    # "state" in session
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.NotIn)):
        name = text_of(test.left)
        return {ast.dump(test.comparators[0]) + " has " + name} if name is not None and result == isinstance(test.ops[0], ast.NotIn) else set()
    if isinstance(test, ast.Compare):
        is_asked = len(test.ops) == 1 and isinstance(test.ops[0], (ast.Is, ast.Eq) if result else (ast.IsNot, ast.NotEq)) and is_nothing(test.comparators[0])
        return {known_as(test.left)} if is_asked else set()
    return set() if result else {known_as(test)}

class StateChecks:
    def __init__(self):
        self.parents, self.ifs, self.trading, self.steps = {}, {}, set(), {}
        self.passed_on = 0
        # Each condition and each function is gone through once, however many comparisons ask for it.
        self.late, self.beside, self.skipped, self.around_step, self.required, self.loads, self.unused, self.idle = {}, {}, {}, {}, {}, {}, {}, {}
        for parent in nodes:
            for field, value in ast.iter_fields(parent):
                for child in value if isinstance(value, list) else (value,):
                    if isinstance(child, ast.AST):
                        self.parents[id(child)] = parent, value if isinstance(value, list) else [], field
        for node in nodes_of(ast.If):
            self.ifs.setdefault(scope_of.get(id(node)), []).append(node)
        # What a trade is part of, up to the file.
        for call in nodes_of(ast.Call):
            node = call if self.is_trade(call) else None
            while node is not None and id(node) not in self.trading:
                self.trading.add(id(node))
                node = self.parents.get(id(node), (None,))[0]
        # Names that stand for the state of the request wherever this file has them.
        self.own = set()
        given = {}
        for (_, name), values in assigned.items():
            given.setdefault(name, []).extend(values)
        others = {name for names in all_parameters.values() for name in names} | bound_otherwise
        for _ in range(8):
            more = {name for name, values in given.items() if name not in self.own and name not in others and values and all(self.is_own(plain(value)) for value in values)}
            if not more:
                break
            self.own |= more

    def is_own(self, value):
        return value.id in self.own if isinstance(value, ast.Name) else is_given(value, "state")

    def names_state(self, value):
        name = called(value)
        return is_given(value, "state") or isinstance(value, ast.Name) and name in self.own or STATE_NAME.search(name) is not None and OTHER_STATE.search(name) is None

    def compares(self, node):
        if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            return False
        left, right = plain(node.left), plain(node.comparators[0])
        # The state of the request is always the same as itself.
        if is_fixed(left) or is_fixed(right) or self.is_own(left) and self.is_own(right):
            return False
        return self.names_state(left) or self.names_state(right)

    def call_checks(self, call):
        name = last_name(call)
        if STATE_CHECK.search(name):
            return bool(arguments(call))
        if CHECKS_ITSELF.search(name):
            return True
        for kw in call.keywords:
            if kw.arg == "expected_state" or kw.arg == "state" and EXPECTS.search(name) and not is_nothing(kw.value) and not self.is_own(plain(kw.value)):
                return True
        if not SAME.search(name) and not (SIGNED.search(name) and not PLAIN_READERS.search(dotted(call.func) or "") and call.args):
            return False
        values = [plain(value) for value in arguments(call)]
        return any(self.names_state(value) for value in values) and not (len(values) > 1 and all(map(self.is_own, values)))

    def trades_in(self, block):
        """The first step of a block that trades the code and goes on, and the last that trades it at all."""
        if id(block) not in self.steps:
            trading = [step for step in block if id(step) in self.trading]
            self.steps[id(block)] = next((position(step) for step in trading if isinstance(step, (ast.Assign, ast.AnnAssign, ast.Expr))), None), position(trading[-1]) if trading else None
        return self.steps[id(block)]

    def is_trade(self, call):
        name = last_name(call)
        if PREPARES.search(name):
            return False
        inside = [node for value in arguments(call) for node in ast.walk(value)]
        if any(text_of(node) == "authorization_code" for node in inside):
            return True
        return CODE_TRADES.search(name) is not None and (any(isinstance(node, ast.Name) and re.search(r"(?:^|_)code$", node.id) or is_given(node, "code") for node in inside) or any(kw.arg == "code" for kw in call.keywords))

    def around(self, node):
        """What a node is in, one after the other up to its function: the parent, the node in it, the list it stands in and the field."""
        while id(node) in self.parents:
            parent, block, field = self.parents[id(node)]
            yield parent, node, block, field
            if isinstance(parent, FUNCTIONS):
                return
            node = parent

    def step_of(self, node):
        """The statement that an expression is part of."""
        while not isinstance(node, ast.stmt) and id(node) in self.parents:
            node = self.parents[id(node)][0]
        return node

    def is_too_late(self, check):
        """Whether the steps ahead of a check, in the blocks around it, already trade the code."""
        step = self.step_of(check)
        if id(step) not in self.late:
            self.late[id(step)] = any(isinstance(node, ast.stmt) and (self.trades_in(block)[0] or position(node)) < position(node) for _, node, block, _ in self.around(step))
        return self.late[id(step)]

    def is_idle(self, check):
        """Whether a request goes on in the same way whatever a check finds: a mismatch that is only logged, a result that nobody looks at, or an error that is caught and forgotten before the code is traded."""
        node, is_joined = check, False
        while id(node) in self.parents:
            parent, _, field = self.parents[id(node)]
            if not isinstance(parent, (ast.BoolOp, ast.UnaryOp, ast.Compare, ast.Await, ast.FormattedValue, ast.JoinedStr)):
                break
            node, is_joined = parent, is_joined or isinstance(parent, ast.BoolOp)
        else:
            return False
        if isinstance(parent, ast.Call):
            return field == "args" and REMARKS.search(dotted(parent.func) or "") is not None
        if isinstance(parent, ast.If) and field == "test":
            return self.does_nothing(parent.body) and self.does_nothing(parent.orelse)
        if isinstance(parent, ast.Assert):
            return field == "test" and self.is_forgotten(parent, "AssertionError")
        # A call can raise an error, a comparison cannot.
        is_call = isinstance(check, ast.Call) and not TELLS.search(last_name(check))
        if isinstance(parent, ast.Expr):
            return self.is_forgotten(parent, "") if is_call else not is_joined
        if is_call or not isinstance(parent, (ast.Assign, ast.AnnAssign)):
            return False
        return self.sets_unused(parent)

    def does_nothing(self, steps):
        if id(steps) not in self.idle:
            self.idle[id(steps)] = self.nothing_in(steps)
        return self.idle[id(steps)]

    def nothing_in(self, steps):
        for step in steps:
            if isinstance(step, ast.Pass):
                continue
            if isinstance(step, ast.Expr) and isinstance(step.value, ast.Call):
                name = dotted(step.value.func) or ""
                if REMARKS.search(name) or last_name(step.value) == "abort" and self.is_forgotten(step, "HTTPException"):
                    continue
            elif isinstance(step, ast.Raise):
                raised = step.exc.func if isinstance(step.exc, ast.Call) else step.exc
                if self.is_forgotten(step, (dotted(raised) or "").rpartition(".")[2] if raised else ""):
                    continue
            elif isinstance(step, (ast.Assign, ast.AnnAssign)) and isinstance(step.value, ast.Constant) and self.sets_unused(step):
                continue
            return False
        return True

    def is_forgotten(self, step, name):
        """Whether an error of a step is caught by something that does nothing about it, and the code is traded after that."""
        def catches(kind):
            kinds = kind.elts if isinstance(kind, ast.Tuple) else [kind]
            return kind is None or any((dotted(item) or "").rpartition(".")[2] in ("Exception", "BaseException", name or "Exception") for item in kinds)
        for parent, _, _, field in self.around(step):
            if field != "body":
                continue
            if isinstance(parent, ast.Try):
                handler = next((handler for handler in parent.handlers if catches(handler.type)), None)
                if handler:
                    return self.trades_after(parent) and self.does_nothing(handler.body)
            elif isinstance(parent, (ast.With, ast.AsyncWith)):
                for item in parent.items:
                    call = item.context_expr
                    if isinstance(call, ast.Call) and last_name(call) == "suppress" and any(map(catches, call.args)):
                        return self.trades_after(parent)
        return False

    def sets_unused(self, step):
        """Whether all that a step sets are variables of a function that are only logged, if they are read at all."""
        scope = scope_of.get(id(step))
        targets = step.targets if isinstance(step, ast.Assign) else [step.target]
        return scope is not None and all(isinstance(target, ast.Name) and target.id not in shared and self.is_unused(scope, target.id) for target in targets)

    def is_unused(self, scope, name):
        if not self.loads:
            self.loads[None] = []
            for node in nodes_of(ast.Name):
                if isinstance(node.ctx, ast.Load):
                    place = scope_of.get(id(node))
                    # A function inside another one can read what that one sets.
                    while place is not None:
                        self.loads.setdefault((place, node.id), []).append(node)
                        place = outer.get(place)
        if (scope, name) not in self.unused:
            # A result that is passed on this often is taken as one that somebody looks at.
            if self.passed_on == 20:
                return False
            self.passed_on += 1
            # What is only read to work itself out is not used either.
            self.unused[scope, name] = True
            self.unused[scope, name] = all(self.is_idle(node) or self.is_too_late(node) for node in self.loads.get((scope, name), []))
            self.passed_on -= 1
        return self.unused[scope, name]

    def is_skipped(self, check):
        """Whether the comparison is only made if there is something to compare, as in "if saved and state != saved: abort()", and nothing else turns the request away when there is not."""
        if not isinstance(check, ast.Compare) or not isinstance(check.ops[0], ast.NotEq):
            return False
        sides = {known_as(side) for side in (check.left, check.comparators[0])}
        skippable = set(sides & self.skipped_around(self.step_of(check)))
        for parent, node, _, _ in self.around(check):
            if isinstance(node, ast.stmt):
                break
            if isinstance(parent, ast.BoolOp) and isinstance(parent.op, ast.And):
                skippable |= {side for side in sides if self.parts_without(parent).get(side, node) is not node}
        return bool(skippable - self.required_in(scope_of.get(id(check)))) if skippable else False

    def parts_without(self, chain):
        """For each value, the part of "a and b and c" that is false without it, or None if there is more than one."""
        if id(chain) not in self.beside:
            parts = self.beside[id(chain)] = {}
            for part in chain.values:
                for name in settled_without(part, False):
                    parts[name] = None if name in parts else part
        return self.beside[id(chain)]

    def skipped_around(self, step):
        """The values without which a step is not reached, while the code is still traded further on."""
        if id(step) not in self.around_step:
            names = set()
            for parent, _, _, field in self.around(step):
                if isinstance(parent, ast.If) and field == "body" and not (parent.orelse and isinstance(parent.orelse[-1], (ast.Return, ast.Raise))) and self.trades_after(parent):
                    if id(parent) not in self.skipped:
                        self.skipped[id(parent)] = settled_without(parent.test, False)
                    names |= self.skipped[id(parent)]
            self.around_step[id(step)] = names
        return self.around_step[id(step)]

    def required_in(self, scope):
        """The values without which a function turns the request away."""
        if scope not in self.required:
            self.required[scope] = {name for node in self.ifs.get(scope, []) if turns_away(node.body) for name in settled_without(node.test, True)}
        return self.required[scope]

    def trades_after(self, step):
        for _, node, block, field in self.around(step):
            if isinstance(node, ast.stmt):
                last = self.trades_in(block)[1]
                if last is not None and last > position(node):
                    return True
        return False

def turns_away(body):
    last = body[-1]
    return isinstance(last, (ast.Return, ast.Raise)) or isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and last_name(last.value) == "abort"

def state_checks():
    """The first place that checks the state of a request before its code is traded."""
    if not any(is_given(node, "code") for node in nodes_of(ast.Call, ast.Subscript)):
        return []
    checks = StateChecks()
    for node in nodes_of(ast.Compare, ast.Call):
        if (checks.call_checks(node) if isinstance(node, ast.Call) else checks.compares(node)) and not checks.is_too_late(node) and not checks.is_idle(node) and not checks.is_skipped(node):
            return [node]
    return []
`;
