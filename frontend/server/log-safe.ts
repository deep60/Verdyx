/** Longest text taken from a request into one log line. */
const MAX_LOGGED = 500;

/**
 * Makes text from a request safe to put in a log line: line breaks and other
 * control characters are escaped, so a crafted URL or error message can't
 * start a fake log line, and it's cut to a sane length.
 */
export function logSafe(value: unknown): string {
  const text = String(value)
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n")
    .replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
  const capped = text.length > MAX_LOGGED ? `${text.slice(0, MAX_LOGGED)}…` : text;
  // Nothing left to remove after the escaping above. This is the form CodeQL's
  // log-injection query recognises as a sanitizer, so it can see the fix.
  return capped.replace(/\n|\r/g, "");
}
