/**
 * The part of the Python helper that finds command-line options which let a
 * server listen on every interface by default. `hostOptions.ts` is the same for
 * JavaScript and Go. It uses the names that `pythonAst.ts` defines before it.
 */
export const PY_HOSTS = String.raw`
HOST_OPTION = re.compile(r"^(?:(?:server|bind|listen|http|sse|mcp)[-_])?(?:host(?:name)?|bind|listen|address|addr|ip)$")
OPEN_ADDRESSES = ("0.0.0.0", "::", "[::]")
# Read as "os.getenv(...)" from the line itself.
READS_ENVIRONMENT = re.compile(r"(?:^|\.)(?:getenv|environ\.get)$")

def called_name(call):
    """The function or method itself, whatever it is called on: info in logging.getLogger(name).info(...)."""
    return getattr(call.func, "attr", None) or getattr(call.func, "id", "")

def is_open(value, follow=True):
    """Whether a default is every interface: "0.0.0.0", a constant of this file with that, or env_or("HOST", "0.0.0.0")."""
    if isinstance(value, ast.Constant):
        return value.value in OPEN_ADDRESSES
    if isinstance(value, ast.Name) and follow:
        given = assigned.get((None, value.id), [])
        return len(given) == 1 and is_open(given[0], False)
    if isinstance(value, ast.Call) and follow:
        name = dotted(value.func) or ""
        return "env" in name.lower() and READS_ENVIRONMENT.search(name) is None and bool(value.args) and is_open(value.args[-1], False)
    return False

def is_host(name):
    return HOST_OPTION.search(name.lstrip("-").lower()) is not None

def option_in(value):
    """typer.Option(...), also in Annotated[str, typer.Option(...)]"""
    if isinstance(value, ast.Subscript) and (dotted(value.value) or "").rpartition(".")[2] == "Annotated":
        return next((item for item in ast.walk(value.slice) if isinstance(item, ast.Call) and called_name(item) == "Option"), None)
    return value if isinstance(value, ast.Call) and called_name(value) == "Option" else None

def open_options():
    """The defaults of --host and the like that are every interface."""
    found = []
    for call in nodes_of(ast.Call):
        if called_name(call) in ("add_argument", "add_option", "option") and any(is_host(text) for text in map(text_of, call.args) if text and text.startswith("--")):
            found += [kw.value for kw in call.keywords if kw.arg == "default" and is_open(kw.value)]
    # Typer makes an option of each parameter of a command that has a default.
    has_typer = any(origin.partition(".")[0] == "typer" for origin in origins.values())
    for function in nodes_of(ast.FunctionDef, ast.AsyncFunctionDef):
        spec = function.args
        pairs = list(zip(reversed([*spec.posonlyargs, *spec.args]), reversed(spec.defaults))) + list(zip(spec.kwonlyargs, spec.kw_defaults))
        is_command = has_typer and any(isinstance(item, ast.Call) and called_name(item) in ("command", "callback") for item in function.decorator_list)
        for parameter, default in pairs:
            option = option_in(default) or option_in(parameter.annotation)
            if default is None or option is None and not is_command:
                continue
            names = [text for text in map(text_of, option.args if option else []) if text and text.startswith("--")] or [parameter.arg]
            if option is default:
                default = option.args[0] if option.args and not (text_of(option.args[0]) or "").startswith("-") else next((kw.value for kw in option.keywords if kw.arg == "default"), None)
            if default is not None and any(map(is_host, names)) and is_open(default):
                found.append(default)
    return found
`;
