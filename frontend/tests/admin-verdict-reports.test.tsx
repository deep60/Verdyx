import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AdminVerdictReports, ReportRow } from "@/components/admin-verdict-reports";
import { adminReportsPath, decisionBody, decisionMessage, exportPath, type AdminVerdictReport } from "@/lib/feedback";

const report: AdminVerdictReport = {
  id: "r1",
  submissionId: "s1",
  shouldBe: "safe",
  reason: "This is our own signed installer",
  status: "open",
  createdAt: "2026-12-15T10:00:00Z",
  scan: { type: "file", target: "setup.exe", verdict: "malicious", confidence: 0.82 },
  engines: [
    { name: "ClamAV", verdict: "benign", confidence: 0.95 },
    { name: "Windows Program Model", verdict: "malicious", confidence: 0.91 },
  ],
  reporter: "analyst1",
  preview: null,
};

const render = (node: React.ReactNode, data?: [unknown[], unknown]) => {
  const client = new QueryClient();
  if (data) client.setQueryData(data[0], data[1]);
  return renderToStaticMarkup(<QueryClientProvider client={client}>{node}</QueryClientProvider>);
};

describe("the owner's review of reported verdicts", () => {
  it("lists open reports with their engine votes", () => {
    const html = render(<AdminVerdictReports />, [[adminReportsPath("open")], { reports: [report] }]);
    expect(html).toContain("Reported verdicts");
    expect(html).toContain("setup.exe");
    expect(html).toContain("This is our own signed installer");
    expect(html).toContain("Windows Program Model");
    expect(html).toContain("analyst1");
    expect(html).toContain("Export Windows program examples");
    expect(html).toContain("Export link examples");
  });

  it("Confirm posts the decision and shows the example note", () => {
    expect(decisionBody("confirm")).toEqual({ decision: "confirm" });
    expect(decisionMessage({ status: "confirmed", exampleKind: "pe", exampleNote: null })).toBe(
      "Confirmed. A training example was saved.",
    );
    expect(
      decisionMessage({ status: "confirmed", exampleKind: "none", exampleNote: "no model for this file type yet" }),
    ).toBe("Confirmed. No training example: no model for this file type yet.");
    expect(decisionMessage({ status: "rejected", exampleKind: null, exampleNote: null })).toBe("Rejected.");
  });

  it("shows the purged-file note before confirming", () => {
    const note = "file already deleted (after 30 days): confirming records the verdict but can't make a model example";
    const html = render(<ReportRow report={{ ...report, preview: note }} />);
    expect(html).toContain("file already deleted (after 30 days)");
  });

  it("downloads one file per model", () => {
    expect(exportPath("pe")).toBe("/api/admin/verdict-reports/export?model=pe");
    expect(exportPath("url")).toBe("/api/admin/verdict-reports/export?model=url");
  });
});
