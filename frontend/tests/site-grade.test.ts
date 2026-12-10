import { describe, expect, it } from "vitest";
import { fixSummary, readSiteGrade } from "../client/src/lib/site-grade";

const report = {
  host: "example.com",
  securityGrade: {
    grade: "C",
    score: 73,
    label: "Passive check of what the site shows any visitor. Not a penetration test.",
    note: null,
    findings: [
      { id: "nosniff-missing", category: "headers", title: "No nosniff", severity: "low", risk: "r", fix: "f", evidence: [] },
      { id: "hsts-missing", category: "transport", title: "No HSTS header", severity: "medium", risk: "r", fix: "Send HSTS", evidence: ["x"] },
      { id: "caa-missing", category: "transport", title: "No CAA record", severity: "info", risk: "r", fix: "f", evidence: [] },
    ],
    passed: [{ id: "https", title: "Served over HTTPS" }],
    notChecked: [{ id: "email", reason: "SPF and DMARC couldn't be looked up." }],
  },
};

describe("website security grade", () => {
  it("reads the grade, worst findings first, with readable category tags", () => {
    const g = readSiteGrade(report)!;
    expect(g.grade).toBe("C");
    expect(g.score).toBe(73);
    expect(g.findings.map((f) => f.id)).toEqual(["hsts-missing", "nosniff-missing", "caa-missing"]);
    expect(g.findings[0].tag).toBe("HTTPS & TLS");
    expect(g.findings[1].tag).toBe("Headers");
    expect(g.passed).toEqual(["Served over HTTPS"]);
    expect(g.notChecked).toEqual([{ id: "email", reason: "SPF and DMARC couldn't be looked up." }]);
  });

  it("returns null for reports made before grades existed", () => {
    expect(readSiteGrade({ host: "example.com" })).toBeNull();
    expect(readSiteGrade(null)).toBeNull();
  });

  it("does not trust malformed fields", () => {
    const g = readSiteGrade({
      securityGrade: {
        grade: "Z",
        score: 400,
        findings: [{ title: "x", severity: "catastrophic", evidence: [1, "ok"] }, "junk", { severity: "high" }],
        passed: "nope",
      },
    })!;
    expect(g.grade).toBeNull();
    expect(g.score).toBeNull();
    expect(g.findings).toHaveLength(1);
    expect(g.findings[0].severity).toBe("info");
    expect(g.findings[0].evidence).toEqual(["ok"]);
    expect(g.passed).toEqual([]);
  });

  it("an ungraded site keeps its reason", () => {
    const g = readSiteGrade({
      securityGrade: { grade: null, score: null, note: "The site answered HTTP 403, so it wasn't graded.", findings: [] },
    })!;
    expect(g.grade).toBeNull();
    expect(g.note).toContain("403");
  });

  it("summarises only findings that cost points", () => {
    const g = readSiteGrade(report)!;
    expect(fixSummary(g.findings)).toBe("2 to fix: 1 medium, 1 low");
    expect(fixSummary(g.findings.filter((f) => f.severity === "info"))).toBe("Nothing to fix");
  });
});
