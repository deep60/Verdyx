import { describe, expect, it } from "vitest";
import { leadsByCategory, readAttackSurface } from "../client/src/lib/attack-surface";

const lead = (id: string, category: string, points: number) => ({
  id,
  category,
  title: `${id} title`,
  points,
  evidence: ["/login"],
  test: "How to test",
  guide: "Authentication Testing",
});

const report = {
  host: "example.com",
  attackSurface: {
    score: 38,
    priority: "medium",
    label: "How much there is to test, not how vulnerable the site is.",
    summary: "Driven by: sign-in and sign-up",
    top: [lead("auth-surface", "application", 15), lead("subdomains", "infrastructure", 6)],
    leads: [
      lead("auth-surface", "application", 15),
      lead("subdomains", "infrastructure", 6),
      lead("redirect-params", "application", 6),
      lead("xss-defence", "exposure", 4),
    ],
    categories: [
      ["infrastructure", 6],
      ["application", 21],
      ["exposure", 4],
    ],
  },
};

describe("attack surface", () => {
  it("reads the score, priority and leads", () => {
    const a = readAttackSurface(report)!;
    expect(a.score).toBe(38);
    expect(a.priority).toBe("medium");
    expect(a.top.map((l) => l.id)).toEqual(["auth-surface", "subdomains"]);
    expect(a.categories).toEqual([
      { category: "infrastructure", points: 6 },
      { category: "application", points: 21 },
      { category: "exposure", points: 4 },
    ]);
  });

  it("groups leads by category, biggest first", () => {
    const groups = leadsByCategory(readAttackSurface(report)!);
    expect(groups.map((g) => g.category)).toEqual(["application", "infrastructure", "exposure"]);
    expect(groups[0].leads.map((l) => l.id)).toEqual(["auth-surface", "redirect-params"]);
  });

  it("returns null for reports without an assessment, and clamps bad values", () => {
    expect(readAttackSurface({ host: "x" })).toBeNull();
    expect(readAttackSurface({ attackSurface: null })).toBeNull();
    const a = readAttackSurface({
      attackSurface: { score: 400, priority: "apocalyptic", leads: [{ title: "x", category: "?", points: -3 }, 7] },
    })!;
    expect(a.score).toBe(100);
    expect(a.priority).toBe("low");
    expect(a.leads).toHaveLength(1);
    expect(a.leads[0]).toMatchObject({ category: "application", points: 0 });
  });
});
