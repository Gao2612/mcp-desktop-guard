import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";
import type { Finding } from "../src/types.js";

/** What is reported on lines on which an archive is unpacked. */
function findings(body: string): Finding[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-tar-"));
  try {
    const source = `import contextlib, hashlib, os, sys, tarfile, zipfile\nfrom pathlib import Path\n${body}\n`;
    fs.writeFileSync(path.join(dir, "a.py"), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-002", "MCP-005"] }).findings
      .filter((finding) => /\bextract(?:all)?\(/.test(finding.snippet ?? ""));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const found = (body: string) => findings(body).map((finding) => `${finding.ruleId}:${finding.severity}`);

/** Each unpacks a tar archive once and leaves it to the archive where the files go. */
const TRUSTS_THE_ARCHIVE = [
  "def get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d)",
  "def get(p, d):\n    tarfile.open(p, 'r:gz').extractall(d)",
  "def get(p, d):\n    t = tarfile.open(p)\n    t.extractall(path=d, filter=None)",
  "def get(p, d):\n    t = tarfile.open(p)\n    t.extractall(d, filter=tarfile.fully_trusted_filter)",
  "def get(p, d):\n    with contextlib.closing(tarfile.open(p)) as t:\n        t.extractall(d)",
  "def get(p, d):\n    t = tarfile.open(p) if p.endswith('.tar') else tarfile.open(p, 'r:xz')\n    t.extractall(d)",
  "def get(t: tarfile.TarFile, d):\n    t.extractall(d)",
  "def unpack(t, d):\n    t.extractall(d)\ndef get(p, d):\n    with tarfile.open(p) as f:\n        unpack(f, d)",
  // The same name is a zip in one branch and a tar in the other.
  "def get(p, d):\n    if zipfile.is_zipfile(p):\n        with zipfile.ZipFile(p) as a:\n            a.testzip()\n    else:\n        with tarfile.open(p) as a:\n            a.extractall(d)",
  "def get(p, d):\n    if p.endswith('.zip'):\n        a = zipfile.ZipFile(p)\n    else:\n        a = tarfile.open(p)\n    a.extractall(d)",
  // Every entry is looked at, but not at where it goes.
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            print(m.name)\n            t.extract(m, d)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            if m.name.endswith('.pyc'):\n                continue\n            t.extract(m, d)",
  // The outcome of the check changes nothing.
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            print((Path(d) / m.name).is_relative_to(d))\n        t.extractall(d)",
  // The condition is not about the entry, or nothing comes of it.
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            if '..' in d:\n                raise ValueError(d)\n        t.extractall(d)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            if '..' in m.name:\n                print('odd')\n        t.extractall(d)",
  "def get(p, d, root):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            Path(d).relative_to(root)\n        t.extractall(d)",
  "def get(p, d, root):\n    with tarfile.open(p) as t:\n        t.extractall(d, members=[m for m in t.getmembers() if Path(d).is_relative_to(root)])",
  "def check(d):\n    if '..' in d:\n        raise ValueError(d)\ndef get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            check(d)\n        t.extractall(d)",
  "def get(p, d, root):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            try:\n                (Path(d) / m.name).relative_to(root)\n            except ValueError as error:\n                log.warning(error)\n        t.extractall(d)",
  "from paths import is_safe\ndef get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            if not is_safe(m):\n                print('odd')\n        t.extractall(d)",
  // It is another archive that is checked.
  "def get(p, q, d):\n    with tarfile.open(q) as o:\n        for m in o.getmembers():\n            if not (Path(d) / m.name).resolve().is_relative_to(d):\n                raise ValueError(m.name)\n    with tarfile.open(p) as t:\n        t.extractall(d)",
  // The check comes too late.
  "def get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d)\n        for m in t.getmembers():\n            if not (Path(d) / m.name).resolve().is_relative_to(d):\n                raise ValueError(m.name)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d, members=t.getmembers())",
  // Written by another function, so another file may be at that path.
  "def pack(p):\n    with tarfile.open(p, 'w') as t:\n        t.add('src')\ndef get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d)"
];

const KEEPS_FILES_IN = [
  "def get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d, filter='data')",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d, filter='tar')",
  "def get(p, d, f):\n    with tarfile.open(p) as t:\n        t.extractall(d, filter=f)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        t.extraction_filter = tarfile.data_filter\n        t.extractall(d)",
  // zipfile drops leading slashes and `..` itself, also where a tar elsewhere has the same name.
  "def get(p, d):\n    if zipfile.is_zipfile(p):\n        with zipfile.ZipFile(p) as a:\n            a.extractall(d)\n            return\n    with tarfile.open(p) as a:\n        a.extractall(d, filter='data')",
  "def get(p, d):\n    try:\n        with tarfile.open(p) as a:\n            a.getnames()\n    finally:\n        with zipfile.ZipFile(p) as a:\n            a.extractall(d)",
  // Every entry is checked by hand.
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            if m.issym() or m.islnk():\n                raise ValueError(m.name)\n            if not (Path(d) / m.name).resolve().is_relative_to(Path(d).resolve()):\n                raise ValueError(m.name)\n            t.extract(m, path=d)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t:\n            if os.path.commonpath([d, os.path.realpath(os.path.join(d, m.name))]) != d:\n                sys.exit('bad archive')\n        t.extractall(d)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        names = t.getnames()\n        for n in names:\n            if n.startswith('/') or '..' in n.split('/'):\n                raise ValueError(n)\n        t.extractall(d)",
  "def _extract_checked(t: tarfile.TarFile, d):\n    keep = []\n    for m in t.getmembers():\n        if not os.path.realpath(os.path.join(d, m.name)).startswith(os.path.realpath(d) + os.sep):\n            raise ValueError(m.name)\n        keep.append(m)\n    t.extractall(d, members=keep)",
  "def inside(d, p):\n    return os.path.commonprefix([os.path.abspath(d), os.path.abspath(p)]) == os.path.abspath(d)\ndef safe_extract(t, d):\n    for m in t.getmembers():\n        if not inside(d, os.path.join(d, m.name)):\n            raise Exception('path traversal')\n    t.extractall(d)\ndef get(p, d):\n    with tarfile.open(p) as t:\n        safe_extract(t, d)",
  "def safe_members(t, d):\n    for m in t.getmembers():\n        if (Path(d) / m.name).resolve().is_relative_to(d):\n            yield m\ndef get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d, members=safe_members(t, d))",
  "from .archives import safe_members\ndef get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d, members=safe_members(t, d))",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        t.extractall(d, members=[m for m in t.getmembers() if (Path(d) / m.name).resolve().is_relative_to(d)])",
  "def check(t, d):\n    for m in t.getmembers():\n        (Path(d) / m.name).resolve().relative_to(d)\n        if m.issym():\n            raise ValueError(m.name)\ndef get(p, d):\n    with tarfile.open(p) as t:\n        check(t, d)\n        t.extractall(d)",
  // The outcome is kept in a variable first, or decides what is taken along.
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            target = (Path(d) / m.name).resolve()\n            inside = target.is_relative_to(d)\n            if not inside:\n                raise ValueError(m.name)\n        t.extractall(d)",
  "def get(p, d):\n    keep = []\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            if '..' not in Path(m.name).parts:\n                keep.append(m)\n        t.extractall(d, members=keep)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        for m in t.getmembers():\n            name = m.name.lstrip('/')\n            try:\n                (Path(d) / name).resolve().relative_to(d)\n            except ValueError:\n                continue\n            t.extract(m, d)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        if any('..' in Path(n).parts for n in t.getnames()):\n            raise ValueError(p)\n        t.extractall(d)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        members = t.getmembers()\n        for i in range(len(members)):\n            m = members[i]\n            if '..' in m.name:\n                raise ValueError(m.name)\n        t.extractall(d)",
  // A Python that has no filters yet.
  "def get(p, d):\n    with tarfile.open(p) as t:\n        try:\n            t.extractall(d, filter='data')\n        except TypeError:\n            t.extractall(d)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        if hasattr(tarfile, 'data_filter'):\n            t.extractall(d, filter='data')\n        else:\n            t.extractall(d)",
  "def get(p, d):\n    with tarfile.open(p) as t:\n        if hasattr(tarfile, 'data_filter'):\n            t.extractall(d, filter='data')\n            return\n        t.extractall(d)",
  // It is known what the archive holds.
  "def get(p, d, s):\n    if hashlib.sha256(Path(p).read_bytes()).hexdigest() != s:\n        raise ValueError('changed')\n    with tarfile.open(p) as t:\n        t.extractall(d)",
  "def copy(p, d):\n    with tarfile.open(p, 'w') as t:\n        t.add('src')\n    with tarfile.open(p) as t:\n        t.extractall(d)",
  // Handed in without a word on what it is, or something else altogether.
  "def get(archive, d):\n    archive.extractall(d)",
  "def get(session, d):\n    session.extract('a.tar', d)"
];

test("MCP-002 reports a tar archive that decides itself where its files go", () => {
  for (const body of TRUSTS_THE_ARCHIVE) assert.deepEqual(found(body), ["MCP-002:high"], body);
});

test("MCP-002 stays silent when a filter, a check or the source keeps the files in place", () => {
  for (const body of KEEPS_FILES_IN) assert.deepEqual(found(body), [], body);
});

test("MCP-002 does not claim that nothing is checked when a method looks at the entries", () => {
  const message = (check: string) =>
    findings(`class Files:\n    def get(self, p, d):\n        with tarfile.open(p) as t:\n            for m in t.getmembers():\n                ${check}\n            t.extractall(d)`)[0]?.message ?? "";
  for (const check of ["self._validate_path(m.name, d)", "if not Files.is_safe(m, d):\n                    raise ValueError(m.name)", "name = m.name\n                paths.check_inside(name)"]) {
    assert.match(message(check), /looks at the entries.*link/, check);
    assert.doesNotMatch(message(check), /or a check of its entries/, check);
  }
  for (const check of ["print(m.name)", "self.log.info(m.name)", "self._validate_path(d)"]) assert.match(message(check), /or a check of its entries/, check);
});
