import ts from "typescript";
import { getPropertyName, visitAst } from "./ast.js";
import { unwrap } from "./moduleCalls.js";

/** Tool names whose whole job is granting approval; a model that can call one approves itself. */
export const APPROVAL_TOOL_NAME =
  /^(?:approve|confirm|consent|authorize)(?:[-_](?:action|request|pending|operation|tool|command|execution|all))?$/i;

const REGISTERS_TOOL = /^(?:registerTool|addTool|defineTool|tool)$/;
const TOOL_ARGUMENTS = /^(?:args|input|params|parameters|toolInput|tool_input|arguments)$/;
const APPROVAL_FLAG = /^(?:approved|approval|confirmed|consent|userApproved|humanApproved)$/;
const UNPACKED_FLAG = /^(?:approved|confirmed|consent)$/;
const APPROVAL_CALLBACK = /^(?:canUseTool|onApprovalRequest|approvalHandler|confirmHandler|requestApproval|askForApproval)$/;

/** A way for the model to approve its own action. `tool` is the name of a tool that does so. */
export interface SelfApproval {
  node: ts.Node;
  kind: "tool" | "flag" | "callback";
  tool?: string;
}

export function findSelfApprovals(ast: ts.SourceFile): SelfApproval[] {
  const found: SelfApproval[] = [];
  visitAst(ast, (node) => {
    if (ts.isCallExpression(node)) {
      const tool = registeredTool(node);
      if (tool && APPROVAL_TOOL_NAME.test(tool) && !node.arguments.some(asksPerson)) found.push({ node, kind: "tool", tool });
    } else if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      if (APPROVAL_FLAG.test(memberName(node) ?? "") && isToolArguments(node.expression) && !isWrittenTo(node)) found.push({ node: nameNode(node), kind: "flag" });
    } else if (ts.isVariableDeclaration(node) && ts.isObjectBindingPattern(node.name) && node.initializer) {
      const flag = node.name.elements.find((element) => UNPACKED_FLAG.test((element.propertyName ?? element.name).getText(ast)));
      if (flag && isToolArguments(node.initializer)) found.push({ node: flag, kind: "flag" });
    }
    const callback = approvalCallback(node);
    if (callback && alwaysAllows(callback)) found.push({ node, kind: "callback" });
  });
  return found;
}

/** The name in `server.registerTool("name", ...)` or `addTool({ name: "name" })`. */
function registeredTool(call: ts.CallExpression): string | undefined {
  const callee = unwrap(call.expression);
  const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isIdentifier(callee) ? callee.text : "";
  if (!REGISTERS_TOOL.test(name) || !call.arguments[0]) return undefined;
  const first = unwrap(call.arguments[0]);
  if (ts.isStringLiteralLike(first)) return first.text;
  const value = ts.isObjectLiteralExpression(first) ? valueOf(first, "name") : undefined;
  return value && ts.isStringLiteralLike(value) ? value.text : undefined;
}

/** `needsApproval: true`: the framework stops and asks a person before the tool runs. */
function asksPerson(argument: ts.Expression): boolean {
  const options = unwrap(argument);
  return ts.isObjectLiteralExpression(options) && options.properties.some((property) => /^(?:needsApproval|requiresApproval|requireApproval|requiresConfirmation)$/.test(property.name?.getText() ?? "") && !(ts.isPropertyAssignment(property) && property.initializer.kind === ts.SyntaxKind.FalseKeyword));
}

function valueOf(object: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined {
  for (const property of object.properties) if (ts.isPropertyAssignment(property) && getPropertyName(property.name) === name) return unwrap(property.initializer);
  return undefined;
}

function memberName(node: ts.PropertyAccessExpression | ts.ElementAccessExpression): string | undefined {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  return ts.isStringLiteralLike(node.argumentExpression) ? node.argumentExpression.text : undefined;
}

const nameNode = (node: ts.PropertyAccessExpression | ts.ElementAccessExpression): ts.Node => (ts.isPropertyAccessExpression(node) ? node.name : node.argumentExpression);

function isToolArguments(expr: ts.Expression): boolean {
  const inner = unwrap(expr);
  if (!ts.isPropertyAccessExpression(inner)) return ts.isIdentifier(inner) && TOOL_ARGUMENTS.test(inner.text);
  // `req.params` of a web server is what a person's browser asked for.
  return TOOL_ARGUMENTS.test(inner.name.text) && !(inner.name.text === "params" && /^(?:req|request)$/.test(inner.expression.getText()));
}

/** `args.approved = await ask()` and `delete args.approved` take the decision out of the model's hands. */
function isWrittenTo(node: ts.Expression): boolean {
  const { parent } = node;
  return ts.isDeleteExpression(parent) || (ts.isBinaryExpression(parent) && parent.left === node && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken);
}

function approvalCallback(node: ts.Node): ts.FunctionLikeDeclaration | undefined {
  let name: string | undefined;
  let value: ts.Node | undefined;
  if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.name) [name, value] = [node.name.getText(), node];
  else if (ts.isPropertyAssignment(node) || ts.isVariableDeclaration(node) || ts.isPropertyDeclaration(node)) [name, value] = [node.name.getText(), node.initializer && unwrap(node.initializer)];
  else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    const target = unwrap(node.left);
    [name, value] = [ts.isPropertyAccessExpression(target) ? target.name.text : ts.isIdentifier(target) ? target.text : undefined, unwrap(node.right)];
  }
  if (!name || !APPROVAL_CALLBACK.test(name.replace(/^["']|["']$/g, "")) || !value) return undefined;
  return ts.isArrowFunction(value) || ts.isFunctionExpression(value) || ts.isFunctionDeclaration(value) || ts.isMethodDeclaration(value) ? value : undefined;
}

/** Whether the first thing a callback does is to say yes. */
function alwaysAllows(callback: ts.FunctionLikeDeclaration): boolean {
  const { body } = callback;
  if (!body) return false;
  if (!ts.isBlock(body)) return isYes(body as ts.Expression);
  const [first] = body.statements;
  return first !== undefined && ts.isReturnStatement(first) && first.expression !== undefined && isYes(first.expression);
}

function isYes(expr: ts.Expression): boolean {
  const inner = unwrap(expr);
  if (inner.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (ts.isCallExpression(inner)) return inner.expression.getText() === "Promise.resolve" && inner.arguments.length === 1 && isYes(inner.arguments[0]);
  if (!ts.isObjectLiteralExpression(inner)) return false;
  const behavior = valueOf(inner, "behavior");
  return (behavior !== undefined && ts.isStringLiteralLike(behavior) && behavior.text === "allow") || valueOf(inner, "approved")?.kind === ts.SyntaxKind.TrueKeyword;
}
