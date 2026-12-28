/** Options that take a value, by launcher. An option that is not listed is read as a switch, so what follows it is still checked. */
const NPM_OPTIONS = ["--prefix", "-C", "--cache", "--registry", "--userconfig", "--globalconfig", "--node-options", "--loglevel", "--workspace", "-w", "--script-shell", "--tag", "--scope", "--call", "-c"];
const VALUE_OPTIONS: Record<string, ReadonlySet<string>> = {
  npx: new Set(NPM_OPTIONS),
  bunx: new Set<string>(),
  pnpm: new Set(["-C", "--dir", "--registry", "--reporter", "--filter", "-F", "--loglevel", "--store-dir"]),
  uvx: new Set([
    "-p", "--python", "-i", "--index", "--default-index", "--index-url", "--extra-index-url", "-f", "--find-links",
    "-c", "--constraint", "--constraints", "--with-requirements", "--with-editable", "--env-file", "--directory",
    "--project", "--config-file", "--cache-dir", "--color", "--index-strategy", "--keyring-provider", "--resolution",
    "--prerelease", "--link-mode", "--exclude-newer", "-P", "--upgrade-package", "--reinstall-package",
    "--refresh-package", "--allow-insecure-host"
  ])
};

/**
 * Every package that an `npx`, `uvx`, `bunx` or `pnpm dlx` command installs.
 * `--package` and `--from` name the package themselves, and the next word is
 * then a program inside it. `--with` adds more packages to the one that runs.
 */
export function launchedPackages(launcher: string, args: string[]): string[] {
  const values = VALUE_OPTIONS[launcher];
  if (!values) return [];
  // `pnpm start` runs a script of the project itself.
  const words = launcher === "pnpm" ? afterDlx(args, values) : args;
  const isPython = launcher === "uvx";
  const packages: string[] = [];
  let namesPackage = false;
  for (let i = 0; i < words.length; i++) {
    const word = words[i];
    if (word === "--" || !word.startsWith("-")) {
      const program = word === "--" ? words[i + 1] : word;
      if (!namesPackage && program !== undefined) packages.push(program);
      break;
    }
    const equals = word.startsWith("--") ? word.indexOf("=") : -1;
    const option = equals > 0 ? word.slice(0, equals) : word;
    const value = () => (equals > 0 ? word.slice(equals + 1) : words[++i]) ?? "";
    if (isPython && (option === "--with" || option === "-w")) packages.push(...value().split(","));
    else if (isPython ? option === "--from" : option === "--package" || option === "-p") {
      packages.push(value());
      namesPackage = true;
    } else if (equals < 0 && values.has(option)) i += 1;
  }
  return [...new Set(packages.map((name) => name.trim()).filter((name) => name !== "" && !isLocalPath(name)))];
}

function afterDlx(args: string[], values: ReadonlySet<string>): string[] {
  const at = args.findIndex((arg, i) => !arg.startsWith("-") && !values.has(args[i - 1] ?? ""));
  return args[at] === "dlx" ? [...args.slice(0, at), ...args.slice(at + 1)] : [];
}

/** A folder on this machine, which nobody upstream can change. */
function isLocalPath(name: string): boolean {
  return /^(?:\.{1,2}(?:[\\/]|$)|\/|~\/|[A-Za-z]:[\\/]|file:)/.test(name);
}

/** `name@1.2.3`, `name==1.2`, or a commit of a repository. */
export function isPinnedPackage(name: string): boolean {
  return /@[0-9]+\.[0-9]+\.[0-9]+|==[0-9]+\.[0-9]+|[@#][0-9a-f]{40}\b/.test(name);
}
