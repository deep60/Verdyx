import { describe, expect, it } from "vitest";
import { tableCell } from "./report";

describe("tableCell", () => {
  it("escapes pipes", () => {
    expect(tableCell("a | b")).toBe("a \\| b");
  });

  it("escapes backslashes before pipes, so a trailing backslash can't cancel the escape", () => {
    // Unescaped, `a\|b` would render as `a\\|b`: a literal backslash and then a cell break.
    expect(tableCell("a\\|b")).toBe("a\\\\\\|b");
    expect(tableCell("C:\\path")).toBe("C:\\\\path");
  });

  it("turns line breaks into spaces so the row stays on one line", () => {
    expect(tableCell("one\ntwo\r\nthree\rfour")).toBe("one two three four");
  });

  it("leaves ordinary text alone", () => {
    expect(tableCell("SHA-256: abc; https://example.com/x?y=1")).toBe("SHA-256: abc; https://example.com/x?y=1");
  });
});
