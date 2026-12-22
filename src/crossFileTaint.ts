import path from "node:path";
import ts from "typescript";
import { createAstFinding, visitAst } from "./ast.js";
import { AuditRule, FileContext, Finding } from "./types.js";

interface ExportedSinkSummary {
  filePath: string;
  relativePath: string;
  fnName: string;
  sinkKind: "shell" | "fs";
  taintedParamIndexes: Set<number>;
  sinkName: string;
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
    "Tracks tainted inputs across ES module import boundaries (caller -> imported helper -> shell/filesystem sink).",
  remediation:
    "Validate and sanitize untrusted arguments at the module entry boundary before passing them into helper functions that invoke shell commands or filesystem APIs."
};

function hasExportModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  const mods = ts.getModifiers(node);
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function analyzeExportedFunctionSinks(ctx: FileContext): ExportedSinkSummary[] {
  if (!ctx.ast) return [];
  const sf = ctx.ast;
  const summaries: ExportedSinkSummary[] = [];

  const inspectFn = (fnName: string, params: ts.NodeArray<ts.ParameterDeclaration>, body: ts.ConciseBody) => {
    const paramIndexByName = new Map<string, number>();
    params.forEach((p, idx) => {
      if (ts.isIdentifier(p.name)) paramIndexByName.set(p.name.text, idx);
    });
    if (paramIndexByName.size === 0) return;

    const bodyText = body.getText(sf);
    const hasPathGuard = /startsWith\s*\(|path\.relative\s*\(|assertWithinRoot|isPathAllowed|path\.basename\s*\(/i.test(bodyText);

    const shellParams = new Set<number>();
    const fsParams = new Set<number>();
    let shellSink = "";
    let fsSink = "";

    visitAst(body, (node) => {
      if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
      const callee = node.expression.getText(sf);
      const arg0Text = node.arguments[0].getText(sf);

      const matchedParamIndexes: number[] = [];
      for (const [pName, idx] of paramIndexByName.entries()) {
        if (new RegExp(`\\b${pName}\\b`).test(arg0Text)) {
          matchedParamIndexes.push(idx);
        }
      }
      if (matchedParamIndexes.length === 0) return;

      const isShell =
        /^(?:child_process\.)?(?:exec|execSync)$/.test(callee) ||
        (/^(?:child_process\.)?spawn(?:Sync)?$/.test(callee) && /shell\s*:\s*true/.test(node.getText(sf)));
      if (isShell) {
        for (const i of matchedParamIndexes) shellParams.add(i);
        shellSink = callee;
        return;
      }

      const isFs =
        /^(?:fs|fsPromises)\.(?:readFile|readFileSync|writeFile|writeFileSync|createWriteStream|createReadStream|unlink|unlinkSync|rm|rmSync)$/.test(
          callee
        );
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
        sinkName: shellSink
      });
    }
    if (fsParams.size > 0) {
      summaries.push({
        filePath: ctx.filePath,
        relativePath: ctx.relativePath,
        fnName,
        sinkKind: "fs",
        taintedParamIndexes: fsParams,
        sinkName: fsSink
      });
    }
  };

  visitAst(sf, (node) => {
    if (ts.isFunctionDeclaration(node) && hasExportModifier(node) && node.name && node.body) {
      inspectFn(node.name.text, node.parameters, node.body);
    } else if (ts.isVariableStatement(node) && hasExportModifier(node)) {
      for (const decl of node.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          decl.initializer &&
          (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
        ) {
          inspectFn(decl.name.text, decl.initializer.parameters, decl.initializer.body);
        }
      }
    }
  });

  return summaries;
}

function resolveImportTarget(fromFile: string, specifier: string, knownFiles: Map<string, FileContext>): string | null {
  if (!specifier.startsWith(".")) return null;
  const dir = path.dirname(fromFile);
  const stripped = specifier.replace(/\.(?:js|mjs|cjs|ts|mts|cts)$/, "");
  const candidates = [
    path.resolve(dir, specifier),
    path.resolve(dir, `${stripped}.ts`),
    path.resolve(dir, `${stripped}.tsx`),
    path.resolve(dir, `${stripped}.js`),
    path.resolve(dir, `${stripped}.mjs`),
    path.resolve(dir, stripped, "index.ts"),
    path.resolve(dir, stripped, "index.js")
  ];
  for (const c of candidates) {
    if (knownFiles.has(c)) return c;
  }
  return null;
}

const CALLER_TAINT_HINT =
  /^(?:args|params|input|payload|req|request|body|query|url|cmd|command|file|filename|filePath|path|target|userInput)$/i;

/**
 * Performs project-wide two-pass cross-file taint analysis across JS/TS files.
 */
export function runCrossFileTaintAnalysis(contexts: FileContext[]): Finding[] {
  const jsTsContexts = contexts.filter((c) => (c.language === "javascript" || c.language === "typescript") && c.ast);
  if (jsTsContexts.length < 2) return [];

  const byAbsPath = new Map<string, FileContext>();
  const summariesByFile = new Map<string, ExportedSinkSummary[]>();

  for (const ctx of jsTsContexts) {
    byAbsPath.set(ctx.filePath, ctx);
    const summaries = analyzeExportedFunctionSinks(ctx);
    if (summaries.length > 0) {
      summariesByFile.set(ctx.filePath, summaries);
    }
  }

  if (summariesByFile.size === 0) return [];

  const findings: Finding[] = [];

  for (const ctx of jsTsContexts) {
    const sf = ctx.ast!;
    // Map local imported identifier -> ExportedSinkSummary
    const importedSinks = new Map<string, ExportedSinkSummary>();

    visitAst(sf, (node) => {
      if (!ts.isImportDeclaration(node) || !ts.isStringLiteral(node.moduleSpecifier)) return;
      const targetAbs = resolveImportTarget(ctx.filePath, node.moduleSpecifier.text, byAbsPath);
      if (!targetAbs) return;
      const targetSummaries = summariesByFile.get(targetAbs);
      if (!targetSummaries) return;

      const bindings = node.importClause?.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) {
          const origName = el.propertyName?.text ?? el.name.text;
          const localName = el.name.text;
          const match = targetSummaries.find((s) => s.fnName === origName);
          if (match) importedSinks.set(localName, match);
        }
      }
    });

    if (importedSinks.size === 0) continue;

    // Inspect functions in caller file for tainted args flowing into imported sinks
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
            if (new RegExp(`\\b${tv}\\b`).test(initText)) {
              taintedVars.add(node.name.text);
              break;
            }
          }
          return;
        }

        if (!ts.isCallExpression(node) || !ts.isIdentifier(node.expression)) return;
        const sinkSummary = importedSinks.get(node.expression.text);
        if (!sinkSummary) return;

        for (const idx of sinkSummary.taintedParamIndexes) {
          const arg = node.arguments[idx];
          if (!arg) continue;
          const argText = arg.getText(sf);
          const matchedVar = [...taintedVars].find((tv) => new RegExp(`\\b${tv}\\b`).test(argText));
          if (!matchedVar) continue;

          const taintPath = [
            `${ctx.relativePath}:${matchedVar}`,
            `${node.expression.text}(${argText})`,
            `${sinkSummary.relativePath}:${sinkSummary.fnName} -> ${sinkSummary.sinkName}(...)`
          ];
          const ruleMeta =
            sinkSummary.sinkKind === "fs"
              ? { ...CROSS_FILE_RULE, cwe: "CWE-22", severity: "high" as const }
              : CROSS_FILE_RULE;
          const f = createAstFinding(
            ctx,
            ruleMeta,
            node,
            `Cross-file taint flows from "${matchedVar}" into imported "${sinkSummary.fnName}" (${sinkSummary.relativePath}) reaching ${sinkSummary.sinkName}().`
          );
          f.confidence = "high";
          f.taintPath = taintPath;
          findings.push(f);
        }
      });
    });
  }

  return findings;
}
