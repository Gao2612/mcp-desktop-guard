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

test("MCP-008 does not take what a program says for what it does", () => {
  const local = 'uvicorn.run(app, host="127.0.0.1")\n';
  for (const source of [
    `@click.option("--host", default="127.0.0.1", help="Use --host 0.0.0.0 to open it up")\ndef serve(host):${SERVES}`,
    `print("Run with --host 0.0.0.0 to open it up")\n${local}`,
    `print(\n    "Run with "\n    f"--host 0.0.0.0 on {port}"\n)\n${local}`,
    `"""Serve.\n\nRun it with --host 0.0.0.0 to open it up.\n"""\n${local}`,
    `def serve():\n    """Run it with --host 0.0.0.0 to open it up."""\n    ${local}`,
    `parser = argparse.ArgumentParser(epilog="example: serve --host 0.0.0.0")\n${local}`,
    `USAGE = """\nserve --host 0.0.0.0   open it up\n"""\nprint(USAGE)\n${local}`,
    `if host == "0.0.0.0":\n    log.warning("--host 0.0.0.0 is open to everybody")\n`,
    `raise ValueError('host="0.0.0.0" needs a token')\n`,
    `é = print("é é é", "--host 0.0.0.0")\n`
  ])
    assert.deepEqual(linesIn("serve.py", source), [], source);
  for (const source of [
    `subprocess.run("python -m server --host 0.0.0.0", shell=True)\n`,
    `subprocess.run(["server", "--host", "0.0.0.0"])\n`,
    `CMD = "uvicorn app:app --host 0.0.0.0"\nprint(CMD)\nos.system(CMD)\n`,
    `SERVER_CMD = "server --host 0.0.0.0"\nprint(SERVER_CMD)\n`,
    `print(subprocess.run("server --host 0.0.0.0", shell=True))\n`,
    `print("server --host 0.0.0.0", file=script)\n`,
    `print("--host 0.0.0.0"); uvicorn.run(app, host="0.0.0.0")\n`,
    `uvicorn.run(app, host="0.0.0.0")\n`
  ])
    assert.equal(linesIn("serve.py", source).length, 1, source);
  const listens = 'server.listen(port, "127.0.0.1");\n';
  for (const source of [
    `program.option("--host <host>", "address; --host 0.0.0.0 opens it up", "127.0.0.1");\n`,
    `console.log("Run with --host 0.0.0.0 to open it up");\n${listens}`,
    `console.log(\`Run with\n  --host 0.0.0.0\n\`);\n${listens}`,
    `const usage = \`Usage:\n  serve --host 0.0.0.0   open it up\n\`;\nconsole.log(usage);\n${listens}`,
    `throw new Error("--host 0.0.0.0 needs a token");\n`,
    `process.stderr.write("--host 0.0.0.0 " + chalk.dim("or --host 0.0.0.0"));\n`,
    `yargs.option("host", { describe: "--host 0.0.0.0 opens it up", default: "127.0.0.1" });\n`
  ])
    assert.deepEqual(linesIn("serve.ts", source), [], source);
  for (const source of [
    `execSync("node server.js --host 0.0.0.0");\n`,
    `spawn("sh", ["-c", "node server.js --host 0.0.0.0"]);\n`,
    `echo("node server.js --host 0.0.0.0").to("start.sh");\n`,
    `console.log(execSync("node server.js --host 0.0.0.0"));\n`,
    `const command = "node server.js --host 0.0.0.0";\nconsole.log(command);\nexecSync(command);\n`,
    `export const command = "node server.js --host 0.0.0.0";\nconsole.log(command);\n`,
    `console.log("--host 0.0.0.0"); server.listen(80, "0.0.0.0");\n`
  ])
    assert.equal(linesIn("serve.ts", source).length, 1, source);
});
