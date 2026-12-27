import ts from "typescript";

/**
 * JSON5 text rewritten as strict JSON, each token on its original line:
 * comments and trailing commas are gone, keys and strings are double-quoted.
 * Rules can then read `{ allow: ['**'] }` and `{"allow": ["**"]}` alike.
 */
export function toStrictJson(content: string): string {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, content);
  const out: string[] = [];
  let comma = -1;
  for (let token = scanner.scan(); token !== ts.SyntaxKind.EndOfFileToken; token = scanner.scan()) {
    const text = scanner.getTokenText();
    const lineBreaks = text.replace(/[^\n]+/g, "");
    if (token === ts.SyntaxKind.WhitespaceTrivia || token === ts.SyntaxKind.NewLineTrivia) out.push(text);
    else if (token === ts.SyntaxKind.SingleLineCommentTrivia || token === ts.SyntaxKind.MultiLineCommentTrivia)
      out.push(` ${lineBreaks}`);
    else if (token === ts.SyntaxKind.CommaToken) comma = out.push(text) - 1;
    else {
      const closes = token === ts.SyntaxKind.CloseBraceToken || token === ts.SyntaxKind.CloseBracketToken;
      if (closes && comma >= 0) out[comma] = "";
      comma = -1;
      const isWord = token === ts.SyntaxKind.Identifier || (token >= ts.SyntaxKind.FirstKeyword && token <= ts.SyntaxKind.LastKeyword);
      // Line breaks escaped inside a string come after it, so later lines keep their number.
      if (token === ts.SyntaxKind.StringLiteral) out.push(JSON.stringify(scanner.getTokenValue()), lineBreaks);
      else if (token === ts.SyntaxKind.NumericLiteral) out.push(String(Number(scanner.getTokenValue())));
      else if (isWord && (/^\s*:/.test(afterTrivia(content, scanner.getTokenEnd())) || !/^(?:true|false|null)$/.test(text)))
        out.push(JSON.stringify(scanner.getTokenValue() || text));
      else if (token !== ts.SyntaxKind.PlusToken) out.push(text);
    }
  }
  return out.join("");
}

/** The first characters after any whitespace and comments. */
function afterTrivia(content: string, end: number): string {
  const rest = /(?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*/y;
  rest.lastIndex = end;
  rest.exec(content);
  return content.slice(rest.lastIndex, rest.lastIndex + 1);
}
