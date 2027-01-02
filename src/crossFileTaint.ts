import path from "node:path";
import ts from "typescript";
import { createAstFinding, parseJsTsAst, visitAst } from "./ast.js";
import { isFileSystemSink, shellCallAt } from "./shellCalls.js";
import { AuditRule, FileContext, Finding } from "./types.js";

interface ExportedSinkSummary {
  filePath: string;
  relativePath: string;
  fnName: string; // "default" for default exports
  sinkKind: "shell" | "fs";
  taintedParamIndexes: Set<number>;
  sinkName: string;
  hopChain: string[];
}

interface ImportedRef {
  targetAbs: string;
  exportName: string; // "default" or named export, or "*" for namespace
}

/** An import as it is written, before it is known which file it names. */
interface WrittenImport {
  localName: string;
  specifier: string;
  exportName: string;
}

/** What the analysis needs to remember of a file once its syntax tree is gone. */
export interface ModuleSummary {
  ctx: FileContext;
  imports: WrittenImport[];
  sinks: ExportedSinkSummary[];
  /** Why the file could not be followed. */
  error?: unknown;
}

const CROSS_FILE_RULE: Omit<AuditRule, "evaluate"> = {
  id: "TAINT-003",
  title: "Cross-File Taint Flow Across Imported Modules (AST Call Graph)",
  category: "mcp",
  severity: "critical",
  cwe: "CWE-78",
  standards: ["OWASP-ASI02", "OWASP-ASI05"],
  languages: ["javascript", "typescript"],
  description:
    "Tracks tainted inputs across ES module & CommonJS import boundaries (named, default, namespace, require, and multi-hop wrappers -> shell/filesystem sink).",
  remediation:
    "Validate and sanitize untrusted arguments at the module entry boundary before passing them into helper functions that invoke shell commands or filesystem APIs."
};

const CALLER_TAINT_HINT =
  /^(?:args|params|input|req|request|payload|body|query|cmd|command|file|filePath|filepath|target|path|userInput|toolArgs|message|data)$/i;

/** Whether a source text uses a name; names may hold `$`, which is not a word character. */
function mentions(text: string, name: string): boolean {
  for (let at = text.indexOf(name); at !== -1; at = text.indexOf(name, at + 1)) {
    if (!/[\w$]/.test(text[at - 1] ?? "") && !/[\w$]/.test(text[at + name.length] ?? "")) return true;
  }
  return false;
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  return Boolean(ts.getModifiers(node)?.some((m) => m.kind === kind));
}

function resolveImportTarget(fromFile: string, specifier: string, byAbsPath: ReadonlyMap<string, unknown>): string | null {
  const baseDir = path.dirname(fromFile);
  const raw = path.resolve(baseDir, specifier);
  const stripped = raw.replace(/\.(?:js|mjs|cjs|ts|mts|cts)$/i, "");
  const candidates = [
    raw,
    `${stripped}.ts`,
    `${stripped}.tsx`,
    `${stripped}.mts`,
    `${stripped}.js`,
    `${stripped}.mjs`,
    `${stripped}.cjs`,
    path.join(stripped, "index.ts"),
    path.join(stripped, "index.js")
  ];
  for (const c of candidates) {
    if (byAbsPath.has(c)) return c;
  }
  return null;
}

function collectExportedFunctions(
  ctx: FileContext
): Array<{ fnName: string; params: ts.NodeArray<ts.ParameterDeclaration>; body: ts.ConciseBody }> {
  if (!ctx.ast) return [];
  const sf = ctx.ast;
  const fns: Array<{ fnName: string; params: ts.NodeArray<ts.ParameterDeclaration>; body: ts.ConciseBody }> = [];

  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.body && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      const isDefault = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword);
      if (isDefault) {
        fns.push({ fnName: "default", params: stmt.parameters, body: stmt.body });
      }
      if (stmt.name) {
        fns.push({ fnName: stmt.name.text, params: stmt.parameters, body: stmt.body });
      }
    } else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
      if (ts.isArrowFunction(stmt.expression) || ts.isFunctionExpression(stmt.expression)) {
        fns.push({ fnName: "default", params: stmt.expression.parameters, body: stmt.expression.body });
      }
    } else if (ts.isVariableStatement(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      for (const decl of stmt.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          decl.initializer &&
          (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
        ) {
          fns.push({ fnName: decl.name.text, params: decl.initializer.parameters, body: decl.initializer.body });
        }
      }
    } else if (ts.isExpressionStatement(stmt) && ts.isBinaryExpression(stmt.expression)) {
      // CommonJS: module.exports.foo = (...) => ... or exports.foo = ...
      const left = stmt.expression.left.getText(sf);
      const right = stmt.expression.right;
      if (
        (ts.isArrowFunction(right) || ts.isFunctionExpression(right)) &&
        /^(?:module\.exports|exports)\.(\w+)$/.test(left)
      ) {
        const name = left.split(".").pop()!;
        fns.push({ fnName: name, params: right.parameters, body: right.body });
      } else if (left === "module.exports" && (ts.isArrowFunction(right) || ts.isFunctionExpression(right))) {
        fns.push({ fnName: "default", params: right.parameters, body: right.body });
      }
    }
  }
  return fns;
}

/** Every import of a file of the project itself, in the order they are written. */
function collectImports(sf: ts.SourceFile): WrittenImport[] {
  const imports: WrittenImport[] = [];
  visitAst(sf, (node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const specifier = node.moduleSpecifier.text;
      const clause = node.importClause;
      if (!clause || !specifier.startsWith(".")) return;

      if (clause.name) {
        imports.push({ localName: clause.name.text, specifier, exportName: "default" });
      }
      if (clause.namedBindings) {
        if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            imports.push({ localName: el.name.text, specifier, exportName: el.propertyName?.text ?? el.name.text });
          }
        } else if (ts.isNamespaceImport(clause.namedBindings)) {
          imports.push({ localName: clause.namedBindings.name.text, specifier, exportName: "*" });
        }
      }
      return;
    }

    // CommonJS require(): const { foo } = require('./helper') or const helper = require('./helper')
    if (
      ts.isVariableDeclaration(node) &&
      node.initializer &&
      ts.isCallExpression(node.initializer) &&
      ts.isIdentifier(node.initializer.expression) &&
      node.initializer.expression.text === "require" &&
      node.initializer.arguments.length === 1 &&
      ts.isStringLiteral(node.initializer.arguments[0])
    ) {
      const specifier = node.initializer.arguments[0].text;
      if (!specifier.startsWith(".")) return;
      if (ts.isIdentifier(node.name)) {
        imports.push({ localName: node.name.text, specifier, exportName: "*" });
      } else if (ts.isObjectBindingPattern(node.name)) {
        for (const el of node.name.elements) {
          if (ts.isIdentifier(el.name)) {
            const prop = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
            imports.push({ localName: el.name.text, specifier, exportName: prop });
          }
        }
      }
    }
  });

  return imports;
}

/** What each local name stands for; an import that names no scanned file is left out. */
function resolveImports({ ctx, imports }: ModuleSummary, byAbsPath: ReadonlyMap<string, unknown>): Map<string, ImportedRef> {
  const refs = new Map<string, ImportedRef>();
  for (const { localName, specifier, exportName } of imports) {
    const targetAbs = resolveImportTarget(ctx.filePath, specifier, byAbsPath);
    if (targetAbs) refs.set(localName, { targetAbs, exportName });
  }
  return refs;
}

function resolveCallToSummary(
  callExpr: ts.Expression,
  imports: Map<string, ImportedRef>,
  summariesByFile: Map<string, ExportedSinkSummary[]>
): ExportedSinkSummary | null {
  if (ts.isIdentifier(callExpr)) {
    const ref = imports.get(callExpr.text);
    if (!ref) return null;
    const list = summariesByFile.get(ref.targetAbs);
    if (!list) return null;
    if (ref.exportName === "*") {
      return list.find((s) => s.fnName === "default") ?? null;
    }
    return list.find((s) => s.fnName === ref.exportName) ?? null;
  }

  if (ts.isPropertyAccessExpression(callExpr) && ts.isIdentifier(callExpr.expression)) {
    const ref = imports.get(callExpr.expression.text);
    if (!ref || ref.exportName !== "*") return null;
    const list = summariesByFile.get(ref.targetAbs);
    if (!list) return null;
    return list.find((s) => s.fnName === callExpr.name.text) ?? null;
  }

  return null;
}

function analyzeDirectExportedSinks(ctx: FileContext): ExportedSinkSummary[] {
  if (!ctx.ast) return [];
  const sf = ctx.ast;
  const summaries: ExportedSinkSummary[] = [];

  for (const { fnName, params, body } of collectExportedFunctions(ctx)) {
    const paramIndexByName = new Map<string, number>();
    params.forEach((p, idx) => {
      if (ts.isIdentifier(p.name)) paramIndexByName.set(p.name.text, idx);
    });
    if (paramIndexByName.size === 0) continue;

    const bodyText = body.getText(sf);
    const hasPathGuard = /startsWith\s*\(|path\.relative\s*\(|assertWithinRoot|isPathAllowed|path\.basename\s*\(/i.test(
      bodyText
    );

    const shellParams = new Set<number>();
    const fsParams = new Set<number>();
    let shellSink = "";
    let fsSink = "";

    visitAst(body, (node) => {
      if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
      const callee = node.expression.getText(sf);
      const arg0Text = (shellCallAt(sf, node)?.command ?? [node.arguments[0]]).map((part) => part.getText(sf)).join(" ");

      const matchedParamIndexes: number[] = [];
      for (const [pName, idx] of paramIndexByName.entries()) {
        if (mentions(arg0Text, pName)) {
          matchedParamIndexes.push(idx);
        }
      }
      if (matchedParamIndexes.length === 0) return;

      const isShell = shellCallAt(sf, node) !== undefined;
      if (isShell) {
        for (const i of matchedParamIndexes) shellParams.add(i);
        shellSink = callee;
        return;
      }

      const isFs = isFileSystemSink(sf, node);
      if (isFs && !hasPathGuard) {
        for (const i of matchedParamIndexes) fsParams.add(i);
        fsSink = callee;
      }
    });

    if (shellParams.size > 0) {
      summaries.push({
        filePath: ctx.filePath,
        relativePath: ctx.relativePath,
        fnName,
        sinkKind: "shell",
        taintedParamIndexes: shellParams,
        sinkName: shellSink,
        hopChain: [`${ctx.relativePath}:${fnName} -> ${shellSink}(...)`]
      });
    }
    if (fsParams.size > 0) {
      summaries.push({
        filePath: ctx.filePath,
        relativePath: ctx.relativePath,
        fnName,
        sinkKind: "fs",
        taintedParamIndexes: fsParams,
        sinkName: fsSink,
        hopChain: [`${ctx.relativePath}:${fnName} -> ${fsSink}(...)`]
      });
    }
  }

  return summaries;
}

/**
 * Reads what the cross-file analysis needs from one file, so that its syntax tree
 * need not be kept until all files are read: in a big project, the trees of all
 * files together take more memory than Node.js gets.
 */
export function summarizeModule(ctx: FileContext): ModuleSummary {
  const summary: ModuleSummary = { ctx, imports: [], sinks: [] };
  if (!ctx.ast) return summary;
  try {
    summary.imports = collectImports(ctx.ast);
    summary.sinks = analyzeDirectExportedSinks(ctx);
  } catch (error) {
    summary.error = error;
  }
  return summary;
}

/**
 * Performs project-wide multi-hop cross-file taint analysis across JS/TS files
 * (supporting named, default, namespace ES imports and CommonJS require()).
 * With `onError`, a file that cannot be followed is handed to it and the others go on.
 */
export function runCrossFileTaintAnalysis(contexts: FileContext[], onError?: (file: string, error: unknown) => void): Finding[] {
  return followModules(
    contexts.filter((c) => (c.language === "javascript" || c.language === "typescript") && c.ast).map(summarizeModule),
    onError
  );
}

/** The same for files that are summarized already. A file that calls into one with a sink is parsed again. */
export function followModules(modules: readonly ModuleSummary[], onError?: (file: string, error: unknown) => void): Finding[] {
  if (modules.length < 2) return [];

  const report = (ctx: FileContext, error: unknown): void => {
    if (!onError) throw error;
    onError(ctx.relativePath, error);
  };
  const byAbsPath = new Map(modules.map((module) => [module.ctx.filePath, module]));
  const summariesByFile = new Map<string, ExportedSinkSummary[]>();
  const importsByFile = new Map<string, Map<string, ImportedRef>>();
  for (const module of modules) {
    importsByFile.set(module.ctx.filePath, resolveImports(module, byAbsPath));
    if (module.sinks.length > 0) summariesByFile.set(module.ctx.filePath, module.sinks);
    if (module.error !== undefined) report(module.ctx, module.error);
  }

  if (summariesByFile.size === 0) return [];

  /** Goes through the files that import one with a sink; nothing can be found in the others. */
  const eachCaller = (step: (ctx: FileContext, sf: ts.SourceFile, imports: Map<string, ImportedRef>) => void): void => {
    for (const { ctx } of modules) {
      const imports = importsByFile.get(ctx.filePath)!;
      if (![...imports.values()].some((ref) => summariesByFile.has(ref.targetAbs))) continue;
      try {
        const ast = ctx.ast ?? parseJsTsAst(ctx.filePath, ctx.content);
        if (ast) step({ ...ctx, ast }, ast, imports);
      } catch (error) {
        report(ctx, error);
      }
    }
  };

  // Multi-hop fixed-point propagation (up to 4 hops: A -> B -> C -> D)
  for (let hop = 0; hop < 3; hop++) {
    let changed = false;
    eachCaller((ctx, sf, imports) => {
      for (const { fnName, params, body } of collectExportedFunctions(ctx)) {
        const paramIndexByName = new Map<string, number>();
        params.forEach((p, idx) => {
          if (ts.isIdentifier(p.name)) paramIndexByName.set(p.name.text, idx);
        });
        if (paramIndexByName.size === 0) continue;

        visitAst(body, (node) => {
          if (!ts.isCallExpression(node)) return;
          const targetSummary = resolveCallToSummary(node.expression, imports, summariesByFile);
          if (!targetSummary) return;

          const matchedParams = new Set<number>();
          for (const targetIdx of targetSummary.taintedParamIndexes) {
            const arg = node.arguments[targetIdx];
            if (!arg) continue;
            const argText = arg.getText(sf);
            for (const [pName, idx] of paramIndexByName.entries()) {
              if (mentions(argText, pName)) {
                matchedParams.add(idx);
              }
            }
          }
          if (matchedParams.size === 0) return;

          const existing = summariesByFile.get(ctx.filePath) ?? [];
          const dup = existing.find((s) => s.fnName === fnName && s.sinkKind === targetSummary.sinkKind);
          if (!dup) {
            existing.push({
              filePath: ctx.filePath,
              relativePath: ctx.relativePath,
              fnName,
              sinkKind: targetSummary.sinkKind,
              taintedParamIndexes: matchedParams,
              sinkName: targetSummary.sinkName,
              hopChain: [`${ctx.relativePath}:${fnName}`, ...targetSummary.hopChain]
            });
            summariesByFile.set(ctx.filePath, existing);
            changed = true;
          }
        });
      }
    });
    if (!changed) break;
  }

  const findings: Finding[] = [];
  const seenKey = new Set<string>();

  eachCaller((ctx, sf, imports) => {
    visitAst(sf, (fnNode) => {
      if (
        !ts.isFunctionDeclaration(fnNode) &&
        !ts.isArrowFunction(fnNode) &&
        !ts.isFunctionExpression(fnNode) &&
        !ts.isMethodDeclaration(fnNode)
      ) {
        return;
      }
      if (!fnNode.body) return;

      const taintedVars = new Set<string>();
      for (const p of fnNode.parameters) {
        if (ts.isIdentifier(p.name) && CALLER_TAINT_HINT.test(p.name.text)) {
          taintedVars.add(p.name.text);
        } else if (ts.isObjectBindingPattern(p.name)) {
          for (const el of p.name.elements) {
            if (ts.isIdentifier(el.name)) taintedVars.add(el.name.text);
          }
        }
      }
      if (taintedVars.size === 0) return;

      visitAst(fnNode.body, (node) => {
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
          const initText = node.initializer.getText(sf);
          for (const tv of taintedVars) {
            if (mentions(initText, tv)) {
              taintedVars.add(node.name.text);
              break;
            }
          }
          return;
        }

        if (!ts.isCallExpression(node)) return;
        const sinkSummary = resolveCallToSummary(node.expression, imports, summariesByFile);
        if (!sinkSummary) return;

        for (const idx of sinkSummary.taintedParamIndexes) {
          const arg = node.arguments[idx];
          if (!arg) continue;
          const argText = arg.getText(sf);
          const matchedVar = [...taintedVars].find((tv) => mentions(argText, tv));
          if (!matchedVar) continue;

          const callText = node.expression.getText(sf);
          const dedupe = `${ctx.relativePath}:${node.getStart(sf)}:${sinkSummary.sinkKind}`;
          if (seenKey.has(dedupe)) continue;
          seenKey.add(dedupe);

          const taintPath = [`${ctx.relativePath}:${matchedVar}`, `${callText}(${argText})`, ...sinkSummary.hopChain];
          const ruleMeta =
            sinkSummary.sinkKind === "fs"
              ? { ...CROSS_FILE_RULE, severity: "high" as const, cwe: "CWE-22" }
              : CROSS_FILE_RULE;

          const finding = createAstFinding(
            ctx,
            ruleMeta,
            node,
            `Cross-file taint flows into imported ${sinkSummary.sinkKind} sink (${taintPath.join(" -> ")}).`
          );
          finding.confidence = "high";
          finding.taintPath = taintPath;
          findings.push(finding);
        }
      });
    });
  });

  return findings;
}
