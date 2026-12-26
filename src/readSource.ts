import fs from "node:fs";
import ts from "typescript";
import type { SupportedLanguage } from "./types.js";

/** Reads a text file in the encodings editors write: UTF-8, or UTF-16 with a byte order mark. */
export function readSource(location: string): string {
  const bytes = fs.readFileSync(location);
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) return bytes.subarray(2).toString("utf16le");
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff)
    return Buffer.from(bytes.subarray(2, bytes.length - (bytes.length % 2))).swap16().toString("utf16le");
  return bytes.toString("utf8").replace(/^\uFEFF/, "");
}

/** The first bytes of a regular file as text, or "" when it cannot be opened. */
export function readStart(location: string): string {
  let handle: number | undefined;
  try {
    if (!fs.statSync(location).isFile()) return "";
    handle = fs.openSync(location, "r");
    const bytes = Buffer.alloc(128);
    return bytes.toString("latin1", 0, fs.readSync(handle, bytes, 0, bytes.length, 0));
  } catch {
    return "";
  } finally {
    if (handle !== undefined) fs.closeSync(handle);
  }
}

/** JavaScript also ends a line, and so a `//` comment, at U+2028 and U+2029. */
export function splitLines(content: string, language: SupportedLanguage): string[] {
  return content.split(language === "javascript" || language === "typescript" ? /\r\n|[\n\r\u2028\u2029]/ : /\r\n|\n|\r/);
}

/**
 * Parses JSON the way the programs that load these files do, so comments and
 * trailing commas do not hide a manifest. Undefined for anything but an object.
 */
export function parseJsonObject(content: string): Record<string, unknown> | undefined {
  let value: unknown;
  try {
    value = JSON.parse(content);
  } catch {
    const { config, error } = ts.parseConfigFileTextToJson("manifest.json", content) as { config?: unknown; error?: unknown };
    if (error) return undefined;
    value = config;
  }
  return isObject(value) ? value : undefined;
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
