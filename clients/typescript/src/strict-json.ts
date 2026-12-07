/**
 * Reading an answer as strictly as `airlock serve` reads a request (`doors/wire.py`): a key
 * that repeats in one object is refused. `JSON.parse` keeps the last of two repeated keys,
 * so `{"decision":"deny","decision":"allow"}` would read as an allow, and a reviver cannot
 * tell: it is called once per key that survived, never for the one that was dropped.
 */

/** The text holds a key twice in one object. */
export class RepeatedKey extends SyntaxError {
  constructor() {
    super("a key repeats in one object");
    this.name = "RepeatedKey";
  }
}

interface Frame {
  /** The keys read so far; undefined for an array. */
  keys: Set<string> | undefined;
  /** The next string in this object is a key: just after `{` or `,`. */
  wantKey: boolean;
}

const QUOTE = 0x22;
const BACKSLASH = 0x5c;

/** The index just past the string that opens at `start`. */
function stringEnd(text: string, start: number): number {
  for (let i = start + 1; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === BACKSLASH) i += 1;
    else if (code === QUOTE) return i + 1;
  }
  throw new SyntaxError("a string is not closed");
}

/**
 * Refuses `text` when any object in it holds a key twice, comparing keys as decoded (`"a"`
 * and `"a"` are the same key). It walks only what decides where a key is: strings,
 * braces, brackets and commas. It does not check the rest of the grammar; `parseStrict`
 * leaves that to `JSON.parse`, which refuses any text that is not one JSON value, so the
 * walk only ever has to be right about text that is valid JSON.
 */
export function refuseRepeatedKeys(text: string): void {
  const stack: Frame[] = [];
  let i = 0;
  while (i < text.length) {
    const char = text[i];
    const top = stack[stack.length - 1];
    if (char === '"') {
      const end = stringEnd(text, i);
      if (top?.keys !== undefined && top.wantKey) {
        // A string literal read alone decodes its escapes exactly as JSON.parse does.
        const key = JSON.parse(text.slice(i, end)) as string;
        if (top.keys.has(key)) throw new RepeatedKey();
        top.keys.add(key);
        top.wantKey = false;
      }
      i = end;
      continue;
    }
    if (char === "{") stack.push({ keys: new Set(), wantKey: true });
    else if (char === "[") stack.push({ keys: undefined, wantKey: false });
    else if (char === "}" || char === "]") stack.pop();
    else if (char === "," && top?.keys !== undefined) top.wantKey = true;
    // Anything else is whitespace, a colon, or part of a number, true, false or null.
    i += 1;
  }
}

/**
 * `JSON.parse`, refusing a key repeated in any object first. Throws `RepeatedKey` for a
 * repeated key and `SyntaxError` for anything else that is not one JSON value.
 */
export function parseStrict(text: string): unknown {
  refuseRepeatedKeys(text);
  return JSON.parse(text) as unknown;
}
