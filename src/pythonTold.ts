/**
 * The part of the Python helper that finds the texts which a program only shows to
 * somebody. `toldTexts.ts` is the same for JavaScript. It uses the names that
 * `pythonAst.ts` and `pythonHosts.ts` define before it.
 */
export const PY_TOLD = String.raw`
TOLD_KEYWORDS = {"help", "description", "epilog", "usage", "short_help", "summary", "example", "examples", "title", "metavar", "prompt"}
TELLS_SOMEBODY = re.compile(r"(?:^|[._])(?:log|logger|logging|console|print|pprint|echo|secho|warn|warnings|exit|fail)(?:$|\.)", re.I)
NAMES_A_TEXT = re.compile(r"usage|help|banner|epilog|desc|doc|text|message|msg|example|hint|info|note|warning|error", re.I)
SHAPES_TEXT = {"format", "join", "strip", "dedent", "upper", "lower", "rstrip", "lstrip", "cleandoc"}

def texts_in(value):
    """The texts that a value is made of, but not those that a call in it is given."""
    if isinstance(value, ast.JoinedStr) or text_of(value) is not None:
        return [value]
    if isinstance(value, (ast.BinOp, ast.IfExp, ast.BoolOp, ast.List, ast.Tuple)):
        return [text for child in ast.iter_child_nodes(value) for text in texts_in(child)]
    if isinstance(value, ast.Call) and called_name(value) in SHAPES_TEXT:
        return [text for child in [*value.args, value.func.value if isinstance(value.func, ast.Attribute) else value] if child is not value for text in texts_in(child)]
    return []

def told_texts():
    """The texts that a program only shows to somebody: its help, what it prints or logs, its errors, docstrings."""
    told, names = [], {}
    for statement in nodes_of(ast.Expr):
        if text_of(statement.value) is not None:
            told.append(statement.value)
    def tell(value):
        told.extend(texts_in(value))
        for item in [value, *(ast.iter_child_nodes(value) if isinstance(value, (ast.BinOp, ast.JoinedStr)) else [])]:
            if isinstance(item, ast.FormattedValue):
                item = item.value
            if isinstance(item, ast.Name):
                names.setdefault(item.id, set()).add(id(item))
    for call in nodes_of(ast.Call):
        for kw in call.keywords:
            if kw.arg in TOLD_KEYWORDS:
                tell(kw.value)
        name = dotted(call.func) or ""
        # print(..., file=script) writes something down that may run later.
        if TELLS_SOMEBODY.search(name) and not any(kw.arg == "file" and "std" not in (dotted(kw.value) or "") for kw in call.keywords) or re.search(r"(?:Error|Exception|Exit|Warning)$", name):
            for value in call.args:
                tell(value)
    # USAGE = "...", if this file does nothing but show it. Other files can import it, so the name has to say so too.
    reads = {}
    for node in nodes_of(ast.Name):
        if isinstance(node.ctx, ast.Load) and node.id in names:
            reads.setdefault(node.id, set()).add(id(node))
    for name, shown in names.items():
        given = assigned.get((None, name), [])
        if NAMES_A_TEXT.search(name) and len(given) == 1 and reads.get(name) == shown and name not in bound_otherwise:
            told.extend(texts_in(given[0]))
    return told

def told_hits():
    """Only those that somebody could take for an open address."""
    return [{"kind": "told", "line": text.lineno, "column": text.col_offset + 1, "detail": "", "end": [text.end_lineno, text.end_col_offset + 1]} for text in told_texts() if any("0.0.0.0" in item.value for item in ast.walk(text) if text_of(item) is not None)]
`;
