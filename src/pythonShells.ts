/**
 * The part of the Python helper that reads a shell program that is fixed in the
 * source, to find the environment variables whose text it runs. Where such a
 * variable gets its value is often out of view, so that does not matter here;
 * what counts is that the program does not set it itself. It uses the names that
 * `pythonAst.ts` defines before it.
 */
export const PY_SHELLS = String.raw`
VARIABLE = re.compile(r"[A-Za-z_]\w*")
ASSIGNMENT = re.compile(r"([A-Za-z_]\w*)(?:\[[^\]]*\])?(\+?)=")
PLAIN = re.compile(r"[^\s'\"\\$\x60<>;&|()]+")
OPENS = {"if", "while", "until", "{", "case", "for", "select"}
CONTINUES = {"then", "do", "else", "elif"}
CLOSES = {"fi", "done", "esac", "}"}
# Commands that run the command that follows them, and their options that take a value.
RUNNERS = {"exec", "command", "builtin", "nohup", "sudo", "doas", "env", "nice", "setsid", "stdbuf", "timeout", "time", "!"}
VALUED = {"-u", "-g", "-n", "-k", "-s", "-a", "-C"}
FILTERS = {"cat", "tee", "sed", "tr", "base64", "envsubst", "head", "tail", "awk", "grep", "xargs"}
# Variables that a machine sets itself, or in which its owner names a program.
MACHINE_VARIABLES = set("""home shell path user logname username pwd oldpwd tmp temp tmpdir lang editor visual pager browser term sudo
cc cxx cpp ld ar make cmake go node npm npx yarn pnpm java ruby perl php pip pip3 python python2 python3 uv git docker kubectl helm cargo rustc
systemroot systemdrive windir comspec programfiles programdata commonprogramfiles appdata localappdata userprofile homedrive homepath public
computername os processor_architecture number_of_processors errorlevel cd date time random allusersprofile""".split())
MACHINE_NAME = re.compile(r"(?:_EXE|_EXECUTABLE|_BIN|_BINARY|_HOME|_DIR|_ROOT|_PATH|_PYTHON)$", re.I)

class ShellReader:
    """Reads a program for sh and its relatives far enough to tell commands from their arguments."""

    def __init__(self, text, depth=0):
        self.text, self.at, self.depth, self.count = text, 0, depth, 0
        # Each use of a variable as code, and each value that the program gives one: where, when, and from which variables.
        self.uses, self.sets = [], {}
        # The variables that "read" fills inside each block, for a block that is fed at its end: done <<< "$STEPS".
        self.reads = {}
        # A word is its text, with a mark for each variable, those variables, and whether it is quoted or a file made on the spot.
        self.read(None, (), 0)

    def number(self):
        self.count += 1
        return self.count

    def read(self, closer, path, depth, is_list=False):
        """Reads commands up to a closing character. Returns the variables whose text they print."""
        text = self.text
        path, words, printed, fed, waiting = list(path[:200]), [], [], [], []
        state = {"word": None, "target": None, "chain": None, "piped": []}

        def word():
            if state["word"] is None:
                state["word"] = ["", [], None]
            return state["word"]

        def end_word():
            done, state["word"] = state["word"], None
            if done is None:
                return
            target, state["target"] = state["target"], None
            if target == "<<<" or target == "<" and done[2] == "file":
                fed.extend(done[1])
            elif target in ("<<", "<<-"):
                waiting.append((done[0], done[2] is not None, target == "<<-"))
            elif target is None:
                words.append(done)

        def end_command(operator, is_pattern=False):
            end_word()
            if is_list:
                printed.extend(name for item in words for name in item[1])
            elif not is_pattern:
                while words and words[0][2] is None and (words[0][0] in OPENS | CONTINUES | CLOSES or words[0][0] in ("function", "in")):
                    first = words[0][0]
                    if first in ("for", "select", "case"):
                        path.append((first, self.number()))
                        if first != "case" and len(words) > 1:
                            self.sets.setdefault(words[1][0], []).append((tuple(path[:200]), self.number(), [name for item in words[2:] for name in item[1]]))
                        words.clear()
                    elif first == "function":
                        words[:] = words[2:]
                    else:
                        words.pop(0)
                        if first in OPENS:
                            path.append((first, self.number()))
                        elif path and first in CLOSES:
                            for names in self.reads.pop(path.pop(), []):
                                names.extend(fed)
                        elif path and first in ("else", "elif"):
                            path[-1] = (path[-1][0], self.number())
                place = (*path[:200], ("&&", state["chain"])) if state["chain"] else tuple(path[:200])
                shown = self.run(words, [*fed, *state["piped"]], place) if words else []
                if operator == "|":
                    state["piped"] = shown
                else:
                    state["piped"] = []
                    printed.extend(shown)
                if operator in ("&&", "||"):
                    state["chain"] = state["chain"] or self.number()
                elif operator != "|":
                    state["chain"] = None
            words.clear()
            fed.clear()

        while self.at < len(text):
            char = text[self.at]
            if closer is not None and char == closer:
                self.at += 1
                end_command("")
                return printed
            is_test = bool(words) and words[0][0] == "[[" and words[-1][0] != "]]"
            plain = PLAIN.match(text, self.at)
            if char == "#" and state["word"] is None:
                end = text.find("\n", self.at)
                self.at = len(text) if end < 0 else end
            elif plain:
                word()[0] += plain.group()
                self.at = plain.end()
            elif char == "\n":
                self.at += 1
                end_word()
                for name, is_quoted, is_indented in waiting:
                    fed.extend([] if is_quoted else self.document(name, is_indented))
                    if is_quoted:
                        self.document(name, is_indented)
                waiting.clear()
                if not is_test:
                    end_command("")
            elif char.isspace():
                self.at += 1
                end_word()
            elif char == "\\":
                if text[self.at + 1:self.at + 2] != "\n":
                    current = word()
                    current[0] += text[self.at + 1:self.at + 2]
                    current[2] = current[2] or "quoted"
                self.at += 2
            elif char == "'":
                end = text.find("'", self.at + 1)
                end = len(text) if end < 0 else end
                current = word()
                current[0] += text[self.at + 1:end]
                current[2] = current[2] or "quoted"
                self.at = end + 1
            elif char == '"':
                current = word()
                current[2] = current[2] or "quoted"
                self.at += 1
                self.quoted(current, path, depth)
            elif char in ("$", "\x60"):
                self.expansion(word(), path, depth)
            elif is_test:
                self.at += 1
                end_word()
            elif char in "<>":
                if text[self.at + 1:self.at + 2] == "(" and depth < 20:
                    self.at += 2
                    names = self.read(")", (*path, ("(", self.number())), depth + 1)
                    current = word()
                    current[0] += "\0" * len(names)
                    current[1] += [(name, True) for name, _ in names]
                    current[2] = "file"
                    continue
                if state["word"] is not None and state["word"][0].isdigit():
                    state["word"] = None
                end_word()
                state["target"] = next(mark for mark in ("<<<", "<<-", "<<", "<&", "<>", ">>", ">&", ">|", "<", ">") if text.startswith(mark, self.at))
                self.at += len(state["target"])
            elif char == "(":
                self.at += 1
                if state["word"] is not None and state["word"][0].endswith("=") and depth < 20:
                    state["word"][1] += self.read(")", path, depth + 1, True)
                elif text.startswith("(", self.at) and state["word"] is None:
                    end = text.find("))", self.at)
                    self.at = len(text) if end < 0 else end + 2
                elif re.compile(r"\s*\)").match(text, self.at):
                    self.at = text.index(")", self.at) + 1
                    state["word"] = None
                    words.clear()
                else:
                    end_command("")
                    path.append(("(", self.number()))
            elif char == ")":
                self.at += 1
                is_pattern = bool(path) and path[-1][0] == "case"
                end_command("", is_pattern)
                if path and path[-1][0] == "(":
                    path.pop()
            elif text.startswith("&>", self.at):
                end_word()
                state["target"] = "&>"
                self.at += 2
            else:
                operator = next(mark for mark in ("&&", "||", "|&", ";;", ";", "&", "|") if text.startswith(mark, self.at))
                self.at += len(operator)
                end_command("|" if operator == "|&" else operator)
        end_command("")
        return printed

    def document(self, name, is_indented):
        """The variables in the text up to a line with this name."""
        found = []
        while self.at < len(self.text):
            end = self.text.find("\n", self.at)
            end = len(self.text) if end < 0 else end
            line = self.text[self.at:end]
            self.at = end + 1
            if (line.lstrip("\t") if is_indented else line) == name:
                break
            found += [(variable, True) for variable in re.findall(r"\$\{?([A-Za-z_]\w*)", line)]
        return found

    def quoted(self, current, path, depth):
        while self.at < len(self.text):
            char = self.text[self.at]
            if char == '"':
                self.at += 1
                return
            if char == "\\":
                current[0] += self.text[self.at + 1:self.at + 2]
                self.at += 2
            elif char in ("$", "\x60"):
                self.expansion(current, path, depth, True)
            else:
                end = re.compile(r"[^\"\\$\x60]+").match(self.text, self.at).end()
                current[0] += self.text[self.at:end]
                self.at = end

    def expansion(self, current, path, depth, is_quoted=False):
        """Reads what starts with a dollar sign or a backquote."""
        text, start = self.text, self.at
        self.at += 1
        following = text[self.at:self.at + 1]
        name = VARIABLE.match(text, self.at)
        names = []
        if text[start] == "\x60" or following == "(" and not text.startswith("((", self.at):
            if depth >= 20:
                return
            closer = "\x60" if text[start] == "\x60" else ")"
            self.at += closer == ")"
            names = [(variable, is_quoted) for variable, _ in self.read(closer, (*path, ("(", self.number())), depth + 1)]
            if not names:
                current[0] += "\1"
        elif following == "(":
            end = text.find("))", self.at)
            self.at = len(text) if end < 0 else end + 2
            current[0] += "\1"
        elif following == "{":
            name = VARIABLE.match(text, self.at + 1)
            left = 0
            while self.at < len(text):
                left += (text[self.at] == "{") - (text[self.at] == "}")
                self.at += 1
                if left == 0:
                    break
            # In a default, "\${CMD:-\$OTHER}", another variable can stand.
            names = [(name.group(), is_quoted)] if name else []
            names += [(variable, is_quoted) for variable in re.findall(r"\$\{?([A-Za-z_]\w*)", text[start + 2:self.at])]
            current[0] += "" if names else "\1"
        elif name:
            self.at = name.end()
            names = [(name.group(), is_quoted)]
        elif following in ("'", '"') and not is_quoted:
            return
        else:
            self.at += 1
            current[0] += "\1"
        current[0] += "\0" * len(names)
        current[1] += names

    def run(self, words, fed, path):
        """Notes what a command does with variables. Returns those whose text it prints."""
        order = self.number()

        def assign(item):
            match = ASSIGNMENT.match(item[0])
            if match:
                self.sets.setdefault(match.group(1), []).append((path, order, [*item[1], *([(match.group(1), True)] if match.group(2) else [])]))
            return match is not None

        def use(names, is_place=False):
            self.uses.extend((name, is_place, is_quoted, path, order) for name, is_quoted in names)

        index = 0
        while index < len(words) and ASSIGNMENT.match(words[index][0]):
            index += 1
        if index == len(words):
            for item in words:
                assign(item)
            return []
        while index < len(words) and words[index][0].split("/")[-1] in RUNNERS:
            runner = words[index][0].split("/")[-1]
            index += 1
            while index < len(words) and (words[index][0].startswith("-") or runner == "env" and ASSIGNMENT.match(words[index][0]) or runner == "timeout" and words[index][0][:1].isdigit()):
                if runner == "command" and words[index][0] in ("-v", "-V"):
                    return []
                index += 2 if words[index][0] in VALUED else 1
        if index >= len(words):
            return []
        first, rest = words[index], words[index + 1:]
        name = first[0].split("/")[-1]
        texts = [item for item in rest if item[0]]
        everything = [variable for item in rest for variable in item[1]]
        leading = len(first[0]) - len(first[0].lstrip("\0"))
        if leading:
            use(first[1][:leading], first[0][leading:leading + 1] == "/")
        elif name == "eval":
            use(everything)
        elif name in SHELLS or re.fullmatch(r"python[\d.]*|node|perl|ruby|php|su|osascript", name):
            is_script_given = False
            for position, item in enumerate(rest):
                flag = item[0]
                if item[2] == "file":
                    use(item[1])
                if flag.startswith("-") and not flag.startswith("--") and (flag.endswith("c") or name not in SHELLS and flag in ("-e", "-E", "-p", "-r")):
                    is_script_given = True
                    if position + 1 < len(rest):
                        program = rest[position + 1]
                        use(program[1])
                        if name in SHELLS and not program[1] and self.depth < 3:
                            use((variable, is_quoted) for variable, _, is_quoted in ShellReader(program[0], self.depth + 1).found())
                    break
                if not flag.startswith("-") and name != "su":
                    is_script_given = flag != "/dev/stdin"
                    break
            if not is_script_given:
                use(fed)
        elif name in ("source", "."):
            use([variable for item in rest if item[2] == "file" for variable in item[1]])
            if any(item[0] == "/dev/stdin" for item in rest):
                use(fed)
        elif name == "trap":
            use(texts[0][1] if texts else [])
        elif name in ("export", "declare", "local", "readonly", "typeset"):
            for item in rest:
                assign(item)
        elif name == "read":
            for item in rest:
                if VARIABLE.fullmatch(item[0]):
                    names = list(fed)
                    self.sets.setdefault(item[0], []).append((path, order, names))
                    for block in path if not fed else ():
                        self.reads.setdefault(block, []).append(names)
        elif name in ("echo", "printf"):
            return everything
        elif name in FILTERS:
            return fed
        return []

    def found(self):
        """The variables that come from outside and are run: name, whether only as the folder of a program, whether in quotes."""
        found, steps = set(), 5000
        for name, is_place, is_quoted, path, order in self.uses:
            pending, seen = [(name, path, order)], set()
            while pending:
                current = pending.pop()
                if current in seen:
                    continue
                seen.add(current)
                name, path, order = current
                is_set = False
                for where, when, names in reversed(self.sets.get(name, [])):
                    steps -= 1
                    if steps < 0:
                        break
                    if when >= order:
                        continue
                    pending += [(source, where, when) for source, _ in names]
                    # A value that is given on the way here for certain replaces the earlier ones.
                    if path[:len(where)] == where:
                        is_set = True
                        break
                if not is_set:
                    found.add((name, is_place, is_quoted))
        return found

PS_ENVIRONMENT = re.compile(r"\[(?:System\.)?Environment\]::GetEnvironmentVariable\(\s*['\"](\w+)['\"][^()]*\)|\b(?:Get-Item|Get-Content|Get-ChildItem|gi|gc|gci)\s+(?:-(?:Literal)?Path\s+)?['\"]?env:[\\/]?(\w+)['\"]?", re.I)
PS_TEXT = re.compile(r"'[^']*(?:'|$)|\"(?:[^\"\x60]|\x60.|\"\")*(?:\"|\x60?$)|(?<![\w$])#[^\n]*", re.S)
PS_VARIABLE = re.compile(r"\$\{?(env:)?(\w+)\}?([\\/]?)", re.I)
PS_ASSIGNMENT = re.compile(r"^[\s({]*(?:\[[\w.\[\]]+\]\s*)?\$\{?(env:)?(\w+)\}?\s*(\+?)=(?!=)(.*)", re.I | re.S)
PS_RUNS = re.compile(r"\b(?:iex|invoke-expression)\b|\.invokescript\(|scriptblock\]::create\(|\b(?:powershell|pwsh)(?:\.exe)?\s[^|]{0,200}?-c\w*\s|\bcmd(?:\.exe)?\s[^|]{0,200}?/[ck]\s|\b(?:ba|z|da)?sh\s[^|]{0,200}?-c\s", re.I)
PS_CALLS = re.compile(r"(?:(?:^|[|{(=])\s*[&.]|\bstart-process\s+(?:-filepath\s)?)\s*\(?\s*\"?(\$\{?(?:env:)?\w+\}?[\\/]?)", re.I)

def without(text, start, end):
    """The text without the parts between two marks."""
    kept, at = [], 0
    while True:
        begin = text.find(start, at)
        if begin < 0:
            return "".join([*kept, text[at:]])
        kept.append(text[at:begin])
        stop = text.find(end, begin + len(start))
        if stop < 0:
            return "".join(kept)
        at = stop + len(end)

def powershell_variables(text):
    text = without(without(text, "<#", "#>"), "@'", "\n'@")
    text = PS_ENVIRONMENT.sub(lambda match: "$" + "env:" + (match.group(1) or match.group(2)), text)
    text = PS_TEXT.sub(lambda match: "" if match.group()[0] == "#" else "''" if match.group()[0] == "'" else re.sub(r"[;\n|{}]", " ", match.group()), text)
    text = re.sub(r"\x60\r?\n|(?<=\|)\s*\n", " ", text)
    found, holds, fixed, level = set(), {}, set(), 0

    def sources(part):
        names = set()
        is_joined = re.search(r"\bjoin-path\b", part, re.I) is not None
        for is_outside, name, slash in PS_VARIABLE.findall(part):
            name = name.lower()
            is_place = bool(slash) or is_joined
            if is_outside:
                names |= set() if name in fixed else {(name, is_place)}
            else:
                names |= {(source, was_place or is_place) for source, was_place in holds.get(name, ())}
        return names

    for statement in re.split(r"[;\n]", text):
        ran = PS_RUNS.search(statement)
        if ran:
            is_fed = "|" in statement[:ran.start()]
            found |= {(name, False, False) for name, _ in sources(statement if is_fed else statement[ran.start():])}
        for call in PS_CALLS.finditer(statement):
            found |= {(name, True, True) if is_place else (name, False, False) for name, is_place in sources(call.group(1))}
        given = PS_ASSIGNMENT.match(statement)
        if given:
            is_outside, name, is_added, value = given.groups()
            values = sources(value)
            if is_outside:
                if not values and level == 0:
                    fixed.add(name.lower())
            else:
                holds[name.lower()] = values | (holds.get(name.lower(), set()) if is_added or level else set())
        level = max(0, level + statement.count("{") - statement.count("}"))
    return found

run_variables = {}

def variables_run(shell, program):
    """The environment variables whose text a program runs, rather than using it as a value."""
    if (shell, program) not in run_variables:
        if shell == "cmd":
            # The text is put in place before the line is read.
            found = {(name, False, False) for name in re.findall(r"%([A-Za-z_]\w*)(?::[^%\n]{0,200})?%", program)}
        elif shell in ("powershell", "pwsh"):
            found = powershell_variables(program)
        else:
            found = ShellReader(program).found()
        run_variables[(shell, program)] = found
    return run_variables[(shell, program)]

environment_values = {}

def key_text(target):
    index = target.slice
    return text_of(index if isinstance(index, ast.Constant) else getattr(index, "value", None))

def values_given(name):
    """What this file puts into a variable of that name, for itself or for a program it starts."""
    if not environment_values:
        environment_values[""] = []
        for node in nodes_of(ast.Assign, ast.Dict, ast.Call):
            pairs = []
            if isinstance(node, ast.Assign):
                pairs = [(key_text(target), node.value) for target in node.targets if isinstance(target, ast.Subscript)]
            elif isinstance(node, ast.Dict):
                pairs = [(text_of(key), value) for key, value in zip(node.keys, node.values) if key is not None]
            elif isinstance(node, ast.Call):
                called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
                if called in ("dict", "update"):
                    pairs = [(kw.arg, kw.value) for kw in node.keywords]
                elif called in ("putenv", "setdefault", "setenv") and len(node.args) == 2:
                    pairs = [(text_of(node.args[0]), node.args[1])]
            for key, value in pairs:
                if key:
                    environment_values.setdefault(key.lower(), []).append((scope_of.get(id(node)), value))
    return environment_values.get(name.lower(), [])

written_out = {}

def is_written_out(value):
    if id(value) not in written_out:
        steps_left[0] = 400
        trusts_constants[0] = True
        written_out[id(value)] = settled_texts(value) is not None
        trusts_constants[0] = False
    return written_out[id(value)]

def is_open_variable(call, name, is_place, is_quoted):
    """Whether text from elsewhere can be in a variable that a fixed program runs."""
    # The program in a folder can be another one, but the folder's name is not read as a command.
    if is_place and is_quoted:
        return False
    given = values_given(name)[:200]
    if any(not is_written_out(value) for _, value in given):
        return True
    if is_place or name.lower() in MACHINE_VARIABLES or MACHINE_NAME.search(name):
        return False
    return not any(scope == scope_of.get(id(call)) for scope, _ in given)
`;
