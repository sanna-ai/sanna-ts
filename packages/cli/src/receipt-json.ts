/**
 * Single-receipt JSON parsing for `sanna verify` / `sanna-verify`.
 *
 * `JSON.parse` silently keeps the last of several members with the same
 * name, so two readers of one receipt file can disagree about its content.
 * The verifier must not accept such a file: a receipt is rejected when any
 * object, at any nesting level, has two members whose decoded names are
 * equal.
 *
 * `JSON.parse` remains the only grammar authority (same accepted inputs,
 * same values, same syntax errors). Only after it succeeds does a single,
 * linear, non-recursive pass over the already-validated text track member
 * names per object scope on an explicit stack. Names are compared after
 * JSON decoding (escapes resolved by `JSON.parse` on the name token itself),
 * by exact UTF-16 code-unit equality: no Unicode normalization, so names that
 * differ only by normalization form stay distinct, as in ordinary JSON.
 * Objects inside arrays, and nested objects, each get their own scope.
 */

const QUOTE = 0x22; // "
const BACKSLASH = 0x5c; // \
const LBRACE = 0x7b; // {
const RBRACE = 0x7d; // }
const LBRACKET = 0x5b; // [
const RBRACKET = 0x5d; // ]
const COMMA = 0x2c; // ,
const COLON = 0x3a; // :

/**
 * `JSON.parse` that additionally rejects duplicate object member names at
 * every nesting level with a `SyntaxError`. Invalid JSON throws exactly what
 * `JSON.parse` throws; valid JSON without duplicates returns the same value.
 */
export function parseReceiptJson(text: string): unknown {
  const value: unknown = JSON.parse(text);
  const at = findDuplicateMember(text);
  if (at >= 0) throw new SyntaxError(`Duplicate object member name in JSON at position ${at}`);
  return value;
}

/**
 * UTF-16 index of the first repeated member name's opening quote, or -1.
 * Only called on text `JSON.parse` has accepted; every loop is still bounded
 * by `text.length`, so it terminates on any input.
 */
function findDuplicateMember(text: string): number {
  // One entry per open container: a name set for objects, null for arrays.
  const scopes: Array<Set<string> | null> = [];
  let expectName = false;
  const n = text.length;
  let i = 0;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c === QUOTE) {
      let j = i + 1;
      let escaped = false;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (d === QUOTE) break;
        if (d === BACKSLASH) {
          escaped = true;
          j += 2;
        } else {
          j += 1;
        }
      }
      // Unreachable after JSON.parse; fail closed rather than guess.
      if (j >= n) throw new SyntaxError("Unterminated string in JSON");
      if (expectName) {
        const name = escaped ? (JSON.parse(text.slice(i, j + 1)) as string) : text.slice(i + 1, j);
        const scope = scopes[scopes.length - 1] as Set<string>;
        if (scope.has(name)) return i;
        scope.add(name);
        expectName = false;
      }
      i = j + 1;
      continue;
    }
    switch (c) {
      case LBRACE:
        scopes.push(new Set<string>());
        expectName = true;
        break;
      case LBRACKET:
        scopes.push(null);
        expectName = false;
        break;
      case RBRACE:
      case RBRACKET:
        scopes.pop();
        expectName = false;
        break;
      case COMMA:
        expectName = scopes[scopes.length - 1] != null;
        break;
      case COLON:
        expectName = false;
        break;
      default:
        // Whitespace, numbers and literals: nothing structural.
        break;
    }
    i += 1;
  }
  return -1;
}
