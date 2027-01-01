/**
 * The part of the Python helper that finds the texts which a program only shows to
 * somebody. `toldTexts.ts` is the same for JavaScript. It uses the names that
 * `pythonAst.ts` and `pythonHosts.ts` define before it.
 */
export const PY_TOLD = String.raw`
TOLD_KEYWORDS = {"help", "description", "epilog", "usage", "short_help", "summary", "example", "examples", "title", "metavar", "prompt"}
# The method itself: console.run(...) does more than tell.
TELLS_SOMEBODY = re.compile(r"(?:^|\.)(?:(?:log|print)_)?(?:log|print|pprint|echo|secho|trace|debug|info|success|notice|warn|warning|error|critical|fatal|exception|exit|fail)$", re.I)
NAMES_A_TEXT = re.compile(r"usage|help|banner|epilog|desc|doc|text|message|msg|example|hint|info|note|warning|error", re.I)
SHAPES_TEXT = {"format", "join", "strip", "dedent", "upper", "lower", "rstrip", "lstrip", "cleandoc"}

def is_only_text(joined):
    """Whether an f-string has no 0.0.0.0 in code that it runs, as in f"{run('--host 0.0.0.0')}"."""
    # Before Python 3.12 its parts have no places of their own, so all of it is text or nothing is.
    parts = [part for part in joined.values if isinstance(part, ast.FormattedValue)]
    shown = {id(text) for part in parts for text in texts_in(part.value)}
    return all(id(item) in shown for part in parts for item in ast.walk(part) if "0.0.0.0" in (text_of(item) or ""))

def texts_in(value):
    """The texts that a value is made of, but not those that a call in it is given."""
    texts, rest = [], [value]
    while rest:
        item = rest.pop()
        if text_of(item) is not None or isinstance(item, ast.JoinedStr) and is_only_text(item):
            texts.append(item)
        elif isinstance(item, (ast.BinOp, ast.IfExp, ast.BoolOp, ast.List, ast.Tuple)):
            rest.extend(ast.iter_child_nodes(item))
        elif isinstance(item, ast.Call) and called_name(item) in SHAPES_TEXT:
            rest.extend(item.args)
            if isinstance(item.func, ast.Attribute):
                rest.append(item.func.value)
    return texts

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
        # print(..., file=script) and sh.echo(..., _out="start.sh") write something down that may run later.
        if TELLS_SOMEBODY.search(name) and not any(kw.arg in ("file", "_out") and "std" not in (dotted(kw.value) or "") for kw in call.keywords) or re.search(r"(?:Error|Exception|Exit|Warning)$", name):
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
