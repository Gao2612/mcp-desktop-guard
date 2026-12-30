import { splitCommand, startedProgram } from "./commandLine.js";

const INSPECTOR = /(?<![\w-])--inspect(?:-brk|-wait|-port)?(?:=(\S*))?(?=\s|$)/g;
// Chromium's DevTools Protocol has no authentication: binding it to every
// interface hands full browser control to anyone who can reach the port,
// while a loopback bind (the default) does not.
const CDP_ALL_INTERFACES =
  /(?<![\w-])--remote-debugging-address(?:=|\s+)(?:0\.0\.0\.0|\[?::\]?)(?=[\s"'`]|$)/;
const ELECTRON = /^electron(?:-forge|-vite|-nightly|mon)?$/;

/**
 * A Node.js debugger flag that matters in a script: one that starts Electron
 * with it, or one that listens on more than this machine, in whatever program.
 * `mocha --inspect-brk` listens on 127.0.0.1 and is how tests are debugged.
 */
export function findExposedInspector(script: string): { flag: string; isPublic: boolean } | undefined {
  // Quotes hold commands of their own: `concurrently "vite" "electron . --inspect"`.
  const commands = splitCommand(script).flatMap((part) => part.split(/\\?["'`]/));
  let found: { flag: string; isPublic: boolean } | undefined;
  for (const command of commands) {
    const cdp = CDP_ALL_INTERFACES.exec(command);
    if (cdp) return { flag: cdp[0], isPublic: true };
    const startsElectron = ELECTRON.test(startedProgram(command.trim()).program);
    for (const [flag, address] of command.matchAll(INSPECTOR)) {
      if (listensPublicly(address ?? "")) return { flag, isPublic: true };
      if (startsElectron) found ??= { flag, isPublic: false };
    }
  }
  return found;
}

/** `0.0.0.0:9229` or another host; a port alone means 127.0.0.1. */
function listensPublicly(address: string): boolean {
  const host = address.replace(/:\d*$/, "");
  if (host === "" || /^\d+$/.test(host) || /^\$\{?\w+\}?$/.test(host)) return false;
  return !/^(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)$/i.test(host);
}
