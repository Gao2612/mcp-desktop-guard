// Builds dist/. npm runs this after an install in this folder, and before it installs the package from GitHub.
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, realpathSync, unlinkSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const compiler = path.join(root, "node_modules", "typescript", "bin", "tsc");
const { npm_config_global: isGlobal, npm_config_global_prefix: prefix, npm_execpath: npm } = process.env;

function run(args, env = process.env) {
  const { status, error } = spawnSync(process.execPath, args, { cwd: root, env, stdio: "inherit" });
  if (error) console.error(error.message);
  if (status !== 0) process.exit(status ?? 1);
}

if (!existsSync(path.join(root, "src"))) {
  // The installed package is built already.
} else if (isGlobal === "true" && npm !== undefined && prefix !== undefined && !existsSync(compiler)) {
  // For `npm install -g`, npm clones the package into a temporary folder and runs `npm install` there to get
  // what the build needs. That one inherits the -g: it installs nothing here, and puts a link to this folder
  // where the package belongs. The package would then be unpacked into this folder, and be gone with it.
  const place = path.join(prefix, process.platform === "win32" ? "" : "lib", "node_modules", "mcp-desktop-guard");
  if (existsSync(place) && lstatSync(place).isSymbolicLink() && realpathSync(place) === realpathSync(root)) {
    unlinkSync(place);
    mkdirSync(place);
  }
  // Once more without the -g. It comes back to this script, and then there is a compiler.
  run([npm, "ci", "--include=dev", "--no-audit", "--no-fund"], Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^npm_config_(?:global|location|omit|only|production)$/i.test(name))));
} else {
  run([compiler, "-p", "tsconfig.json"]);
  // npm does this itself, but not where a link from a broken install is left.
  chmodSync(path.join(root, "dist", "cli.js"), 0o755);
}
