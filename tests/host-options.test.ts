import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { scanDirectory } from "../src/scanner.js";

/** The lines that MCP-008 reports in a file. */
function linesIn(name: string, source: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-host-"));
  try {
    fs.writeFileSync(path.join(dir, name), source, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-008"] }).findings.map(({ line }) => line);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const SERVES = "\n    uvicorn.run(app, host=host)\n";

test("MCP-008 reports a --host option of a Python server that is open by default", () => {
  const samples: Array<[number[], string]> = [
    [[1], `@click.option("--host", default="0.0.0.0")\ndef serve(host):${SERVES}`],
    [[3], `@click.option(\n    "--host", "-h",\n    default="0.0.0.0",\n    help="Address",\n)\ndef serve(host):${SERVES}`],
    [[1], `def serve(host: str = typer.Option("0.0.0.0", "--host", "-H", help="Address")):${SERVES}`],
    [[2], `def serve(host: str = typer.Option(\n    "0.0.0.0",\n    "--host",\n)):${SERVES}`],
    [[1], `def serve(host: str = typer.Option("0.0.0.0")):${SERVES}`],
    [[2], `def serve(\n    host: Annotated[str, typer.Option("--bind-host")] = "0.0.0.0",\n):${SERVES}`],
    [[2], `def serve(\n    host: Annotated[str, typer.Option(help="Address")] = "::",\n):${SERVES}`],
    [[5], `import typer\napp = typer.Typer()\n\n@app.command()\ndef serve(host: str = "0.0.0.0", port: int = 8080):${SERVES}`],
    [[1], `parser.add_argument("--host", type=str, default="0.0.0.0")\nuvicorn.run(app, host=parser.parse_args().host)\n`],
    [[4], `parser.add_argument(\n    "--host",\n    type=str,\n    default="0.0.0.0",\n)\nuvicorn.run(app, host=parser.parse_args().host)\n`],
    [[2], `HOST = "127.0.0.1"\nparser.add_argument("--listen", default=env_or("LISTEN", "0.0.0.0"))\nserver.serve_forever()\n`],
    [[1], `parser.add_argument("--ip", default="0.0.0.0")\nHTTPServer((args.ip, 80), Handler).serve_forever()\n`],
    [[1], `get_parser().add_argument("--host", default="0.0.0.0")\nserver.serve_forever()\n`],
    [[3], `EVERYWHERE = "0.0.0.0"\n\nparser.add_argument("--host", default=EVERYWHERE)\nserver.serve_forever()\n`]
  ];
  for (const [lines, source] of samples) assert.deepEqual(linesIn("serve.py", source), lines, source);
});

test("MCP-008 leaves other options and defaults of Python programs alone", () => {
  for (const source of [
    `@click.option("--host", default="127.0.0.1")\ndef serve(host):${SERVES}`,
    `@click.option("--host", default="127.0.0.1", help='default="0.0.0.0" opens it up')\ndef serve(host):${SERVES}`,
    `def serve(host: str = typer.Option("localhost", "--host", help="0.0.0.0 for everybody")):${SERVES}`,
    `parser.add_argument("--host", help="default is 0.0.0.0")\nserver.serve_forever()\n`,
    `parser.add_argument("--allowed-ip", default="0.0.0.0")\nserver.serve_forever()\n`,
    `parser.add_argument("--database-host", default="0.0.0.0")\nserver.serve_forever()\n`,
    // A client: it asks the address, nothing listens there.
    `parser.add_argument("--host", default="0.0.0.0")\nargs = parser.parse_args()\nprint(requests.get(f"http://{args.host}:{args.port}/health").text)\n`,
    `parser.add_argument("--host", default="0.0.0.0")\nsock.connect((args.host, args.port))\n`,
    `parser.add_argument("--ip", default="0.0.0.0", help="address of the camera")\ncamera = Camera(args.ip)\n`,
    `def probe(host: str = "0.0.0.0"):\n    return host\n`,
    `parser.add_argument("--host", default="0.0.0.0")\napp.add_middleware(Auth, verify=authenticate)\nserver.serve_forever()\n`
  ])
    assert.deepEqual(linesIn("serve.py", source), [], source);
});

test("MCP-008 reports a --host option of a Node or Go server that is open by default", () => {
  const samples: Array<[string, number[], string]> = [
    ["a.ts", [1], `program.option("-H, --host <host>", "address", "0.0.0.0");\nserver.listen(port, options.host);\n`],
    ["a.ts", [4], `program.option(\n  "--host <host>",\n  "address",\n  "0.0.0.0"\n);\nserver.listen(port, options.host);\n`],
    ["a.ts", [1], `program.addOption(new Option("--host <host>", "address").default("0.0.0.0"));\nserver.listen(port, options.host);\n`],
    ["a.ts", [1], `cli.option("--host <host>", "address", { default: "0.0.0.0" });\nserver.listen(port, options.host);\n`],
    ["a.ts", [1], `yargs.option("host", { type: "string", default: "::" });\nserver.listen(port, argv.host);\n`],
    ["a.ts", [3], `const { values } = parseArgs({\n  options: {\n    host: { type: "string", default: "0.0.0.0" }\n  }\n});\nserver.listen(port, values.host);\n`],
    ["a.ts", [1], `static flags = { host: Flags.string({ description: "address", default: "0.0.0.0" }) };\n`],
    ["a.ts", [3], `const EVERYWHERE = "0.0.0.0";\n\nprogram.option("--host <host>", "address", EVERYWHERE);\nserver.listen(port, options.host);\n`],
    ["a.go", [4], `package main\n\nfunc main() {\n\thost := flag.String("host", "0.0.0.0", "address")\n\thttp.ListenAndServe(*host+":80", nil)\n}\n`],
    ["a.go", [4], `package main\n\nfunc init() {\n\tserveCmd.Flags().StringVarP(&host, "host", "H", "0.0.0.0", "address")\n}\n`]
  ];
  for (const [name, lines, source] of samples) assert.deepEqual(linesIn(name, source), lines, source);
  for (const [name, source] of [
    ["a.ts", `program.option("--host <host>", "address, 0.0.0.0 for everybody", "127.0.0.1");\nserver.listen(port, options.host);\n`],
    ["a.ts", `program.option("--upstream <host>", "address", "0.0.0.0");\nserver.listen(port, "127.0.0.1");\n`],
    ["a.ts", `program.option("--host <host>", "0.0.0.0");\nserver.listen(port, options.host);\n`],
    ["a.ts", `program.option("--host <host>", "address", "0.0.0.0");\nawait fetch(\`http://\${options.host}:\${options.port}/health\`);\n`],
    ["a.ts", `const headers = { host: { default: "0.0.0.0" } };\n`],
    ["a.go", `package main\n\nfunc main() {\n\thost := flag.String("host", "127.0.0.1", "address, 0.0.0.0 for everybody")\n\thttp.ListenAndServe(*host+":80", nil)\n}\n`]
  ])
    assert.deepEqual(linesIn(name, source), [], source);
});

test("MCP-008 reads the options of Python that does not parse", () => {
  const old = (line: string) => linesIn("serve.py", `${line}\nserver.serve_forever()\nprint "done"\n`);
  assert.deepEqual(old('parser.add_argument("--host", default="0.0.0.0")'), [1]);
  assert.deepEqual(old('host = typer.Option("0.0.0.0", "--host")'), [1]);
  assert.deepEqual(old(`parser.add_argument("--host", default="127.0.0.1", help='default="0.0.0.0" opens it up')`), []);
});
