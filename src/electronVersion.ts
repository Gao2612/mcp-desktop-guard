import fs from "node:fs";
import path from "node:path";
import type { FileContext } from "./types.js";

/**
 * Lowest Electron major version the nearest package.json that names Electron
 * allows, looking no further up than the scan root. Undefined when there is no
 * such manifest or its range has no clear lower bound.
 */
export function lowestElectronMajor(ctx: FileContext): number | undefined {
  const root = path.resolve(ctx.filePath.slice(0, ctx.filePath.length - ctx.relativePath.length) || ".");
  for (let dir = path.dirname(path.resolve(ctx.filePath)); ; dir = path.dirname(dir)) {
    const spec = readElectronSpec(path.join(dir, "package.json"));
    if (spec !== undefined) {
      const match = /^(?:[\^~=v]|>=)?\s*(\d+)(?:\.[\dx*]+){0,2}(?:-[\w.]+)?$/.exec(spec.trim());
      return match ? Number(match[1]) : undefined;
    }
    if (dir === root || path.dirname(dir) === dir) return undefined;
  }
}

function readElectronSpec(manifestPath: string): string | undefined {
  try {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as Record<string, Record<string, unknown> | undefined>;
    for (const group of ["dependencies", "devDependencies"]) {
      const spec = manifest[group]?.electron;
      if (typeof spec === "string") return spec;
    }
  } catch {
    // No readable manifest here; keep looking further up.
  }
  return undefined;
}
