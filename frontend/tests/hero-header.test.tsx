import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TextRoll } from "../client/src/components/motion/text-roll";
import { canTrackPointer } from "../client/src/hooks/use-cursor-look";

describe("TextRoll", () => {
  it("renders the label twice but hides the copy from screen readers", () => {
    const html = renderToStaticMarkup(<TextRoll>Pricing</TextRoll>);
    expect(html.match(/Pricing/g)).toHaveLength(2);
    expect(html.match(/aria-hidden="true"/g)).toHaveLength(1);
  });
});

describe("canTrackPointer", () => {
  const stub = (matches: (query: string) => boolean) =>
    vi.stubGlobal("matchMedia", (query: string) => ({ matches: matches(query), media: query }));
  afterEach(() => vi.unstubAllGlobals());

  it("is true for a mouse with motion allowed", () => {
    stub((q) => q.includes("hover: hover"));
    expect(canTrackPointer()).toBe(true);
  });

  it("is false for touch devices", () => {
    stub(() => false);
    expect(canTrackPointer()).toBe(false);
  });

  it("is false when the user asks for reduced motion", () => {
    stub(() => true);
    expect(canTrackPointer()).toBe(false);
  });
});
