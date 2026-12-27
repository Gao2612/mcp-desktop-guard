/** The commands that a shell line runs one after another, or side by side. */
export function splitCommand(command: string): string[] {
  return command.split(/&&|\|\||[;&|]/).map((part) => part.trim());
}

const WRAPPER = /^(?:[A-Za-z_]\w*=\S*|cross-env|npx|pnpx|bunx|-y|--yes|exec|dlx|pnpm|yarn|npm|bun|--)$/;

/** The program one command starts, without the package runner or environment variables in front, and its arguments. */
export function startedProgram(command: string): { program: string; rest: string } {
  const words = command.split(/\s+/);
  const at = words.findIndex((word) => !WRAPPER.test(word));
  const program = (words[at] ?? "").replace(/^(?:\.\/)?node_modules\/\.bin\//, "").replace(/@[\w.^~-]+$/, "");
  return { program, rest: words.slice(at + 1).join(" ") };
}
