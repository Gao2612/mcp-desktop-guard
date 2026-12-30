/**
 * The part of the Python helper that finds OAuth callbacks which look the
 * `state` they were given up and turn the request away when nothing is stored
 * for it. Reading, requiring or logging a `state` does not count, as in
 * `looksUpState` for JavaScript. It uses the names that `pythonAst.ts` and
 * `pythonStoredCode.ts` define before it.
 */
export const PY_STATE = String.raw`
LOOKUP = re.compile(r"(?:get|take|find|load|consume|pop|lookup|fetch|read|verify|validate)(?![a-z])")
REQUEST_VALUES = re.compile(r"(?:^|\.)(?:args|values|query_params|query|GET|params)$")

def is_state_read(value):
    """request.args.get("state"), request.query_params["state"]"""
    if isinstance(value, ast.Call):
        return isinstance(value.func, ast.Attribute) and value.func.attr == "get" and bool(value.args) and text_of(value.args[0]) == "state" and REQUEST_VALUES.search(dotted(value.func.value) or "") is not None
    return isinstance(value, ast.Subscript) and key_text(value) == "state" and REQUEST_VALUES.search(dotted(value.value) or "") is not None

def looked_up(value, states):
    """Whether a value is what something holds under the state: store.get(state), logins[state], also awaited or only if there is a state."""
    if isinstance(value, ast.IfExp):
        return looked_up(value.body, states)
    if isinstance(value, ast.Await):
        value = value.value
    if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute) or not LOOKUP.match(value.func.attr) or is_state_read(value):
        return False
    return is_state(next(iter([*value.args[:1], *(kw.value for kw in value.keywords if kw.arg in ("key", "state", "id"))]), None), states)

def is_state(value, states):
    return isinstance(value, ast.Name) and value.id in states or value is not None and is_state_read(value)

def refused(test, states, looked):
    """Whether the lack of a stored login alone makes a condition true: "not login", "login is None or expired", "state not in logins"."""
    if isinstance(test, ast.BoolOp):
        return isinstance(test.op, ast.Or) and any(refused(value, states, looked) for value in test.values)
    if isinstance(test, ast.UnaryOp):
        return isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name) and test.operand.id in looked
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    if isinstance(test.ops[0], ast.NotIn):
        return is_state(test.left, states) and not isinstance(test.comparators[0], (ast.List, ast.Tuple, ast.Set, ast.Constant))
    return isinstance(test.ops[0], (ast.Is, ast.Eq)) and isinstance(test.left, ast.Name) and test.left.id in looked and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None

def state_lookups():
    """The conditions that turn an unknown state away."""
    given, conditions = {}, {}
    for node in nodes_of(ast.Assign, ast.NamedExpr):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        given.setdefault(scope_of.get(id(node)), []).extend((target.id, node.value) for target in targets if isinstance(target, ast.Name))
    for node in nodes_of(ast.If):
        if node.body and isinstance(node.body[-1], (ast.Return, ast.Raise)):
            conditions.setdefault(scope_of.get(id(node)), []).append(node.test)
    found = []
    for scope, tests in conditions.items():
        pairs = given.get(scope, [])
        states = {name for name, value in pairs if is_state_read(value)}
        looked = {name for name, value in pairs if looked_up(value, states)}
        if states or looked:
            found += [test for test in tests if refused(test, states, looked)]
    return found
`;
