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

def is_fixed(value):
    if isinstance(value, ast.Attribute):
        return isinstance(value.value, ast.Name) and value.value.id[:1].isupper() and value.attr[:1].isupper()
    return isinstance(value, (ast.Constant, ast.UnaryOp))

def truth_without(test, wanted):
    """What a condition comes to if a value is missing: "not saved or x" is true, "saved and x" false. None if that depends on more."""
    if isinstance(test, ast.BoolOp):
        settles = isinstance(test.op, ast.Or)
        sides = [truth_without(value, wanted) for value in test.values]
        return settles if settles in sides else None if None in sides else not settles
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        answer = truth_without(test.operand, wanted)
        return None if answer is None else not answer
    # all([code, state])
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "all" and test.args and isinstance(test.args[0], (ast.List, ast.Tuple)):
        return False if any(truth_without(item, wanted) is False for item in test.args[0].elts) else None
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and is_nothing(test.comparators[0]) and isinstance(test.ops[0], (ast.Is, ast.Eq, ast.IsNot, ast.NotEq)) and ast.dump(plain(test.left)) == wanted:
        return isinstance(test.ops[0], (ast.Is, ast.Eq))
    return False if ast.dump(plain(test)) == wanted else None

class StateChecks:
    def __init__(self):
        self.parents, self.ifs, self.trading, self.steps, self.required = {}, {}, {}, {}, {}
        for parent in nodes:
            for field in ("body", "orelse", "finalbody", "handlers", "test", "values", "operand", "left", "value", "args", "comparators", "items"):
                value = getattr(parent, field, None)
                for child in value if isinstance(value, list) else (value,):
                    if isinstance(child, ast.AST):
                        self.parents[id(child)] = parent, value if isinstance(value, list) else [], field
        for node in nodes_of(ast.If):
            self.ifs.setdefault(scope_of.get(id(node)), []).append(node)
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

    def trades_code(self, step):
        if id(step) not in self.trading:
            self.trading[id(step)] = any(self.is_trade(node) for node in ast.walk(step) if isinstance(node, ast.Call))
        return self.trading[id(step)]

    def trades_in(self, block):
        """The first step of a block that trades the code and goes on, and the last that trades it at all."""
        if id(block) not in self.steps:
            trading = [step for step in block if self.trades_code(step)]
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

    def is_too_late(self, check):
        """Whether the steps ahead of a check, in the blocks around it, already trade the code."""
        for _, node, block, field in self.around(check):
            if isinstance(node, ast.stmt):
                first = self.trades_in(block)[0]
                if first is not None and first < position(node):
                    return True
        return False

    def is_only_logged(self, check):
        """if state != saved: log.warning("mismatch"), and on it goes."""
        for parent, _, _, field in self.around(check):
            if isinstance(parent, ast.If):
                return field == "test" and not parent.orelse and all(isinstance(step, ast.Pass) or isinstance(step, ast.Expr) and isinstance(step.value, ast.Call) and REMARKS.search(dotted(step.value.func) or "") is not None for step in parent.body)
            if not isinstance(parent, (ast.BoolOp, ast.UnaryOp, ast.Compare)):
                return False
        return False

    def is_skipped(self, check):
        """Whether the comparison is only made if there is something to compare, as in "if saved and state != saved: abort()", and nothing else turns the request away when there is not."""
        if not isinstance(check, ast.Compare) or not isinstance(check.ops[0], ast.NotEq):
            return False
        for side in (check.left, check.comparators[0]):
            wanted, skippable = ast.dump(plain(side)), False
            for parent, node, block, field in self.around(check):
                if isinstance(parent, ast.BoolOp) and isinstance(parent.op, ast.And):
                    skippable = any(value is not node and truth_without(value, wanted) is False for value in parent.values)
                elif isinstance(parent, ast.If) and field == "body" and truth_without(parent.test, wanted) is False:
                    skippable = not (parent.orelse and isinstance(parent.orelse[-1], (ast.Return, ast.Raise))) and self.trades_after(parent)
                if skippable:
                    break
            if skippable and not self.is_required(scope_of.get(id(check)), wanted):
                return True
        return False

    def is_required(self, scope, wanted):
        """Whether a function turns the request away if a value is missing."""
        if (scope, wanted) not in self.required:
            self.required[scope, wanted] = any(turns_away(node.body) and truth_without(node.test, wanted) is True for node in self.ifs.get(scope, []))
        return self.required[scope, wanted]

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
        if (checks.call_checks(node) if isinstance(node, ast.Call) else checks.compares(node)) and not checks.is_too_late(node) and not checks.is_only_logged(node) and not checks.is_skipped(node):
            return [node]
    return []
`;
