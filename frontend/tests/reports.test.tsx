import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ReportsPanel } from "@/components/reports-panel";
import { toDashboardTab } from "@/lib/dashboard";
import {
  type Report,
  type ReportRun,
  domainsUrl,
  gapWarning,
  reportUrl,
  severityBreakdown,
  trend,
} from "@/lib/reports";

const run = (id: string, startedAt: string, detected: number, incomplete: string[] = []): ReportRun => ({
  id,
  startedAt,
  status: incomplete.length ? "incomplete" : "complete",
  incomplete,
  detected,
  new: 0,
  reopened: 0,
  subdomainsLive: 10,
  subdomainsTruncated: false,
  scannerVersion: "verdyx-recon/3.0",
});

const report: Report = {
  format: "verdyx-report/1",
  domain: "example.com",
  owner: "Personal",
  teamId: null,
  verified: true,
  generatedAt: "2026-12-02T10:00:00Z",
  periodDays: 90,
  periodStart: "2026-09-03T10:00:00Z",
  coverage: "Verdyx checks a domain's subdomains for takeover risks.",
  summary: {
    headline: "2 unresolved issues on example.com, 1 of them high or critical.",
    unresolved: [
      ["high", 1],
      ["medium", 1],
    ],
    unresolvedTotal: 2,
    byStatus: [
      ["new", 1],
      ["fixed", 1],
    ],
    foundInPeriod: 2,
    resolvedInPeriod: 1,
    reopenedInPeriod: 0,
    medianDaysToResolve: 3.5,
    oldestUnresolvedSince: "2026-11-01T10:00:00Z",
    scansInPeriod: 2,
    lastScanAt: "2026-12-01T10:00:00Z",
    lastScanGaps: ["javascript"],
  },
  runs: [run("r2", "2026-12-01T10:00:00Z", 2, ["javascript"]), run("r1", "2026-11-01T10:00:00Z", 4)],
  findings: [
    {
      id: "f1",
      kind: "subdomain_takeover",
      asset: "old.example.com",
      title: "Possible subdomain takeover of old.example.com",
      severity: "high",
      confidence: "likely",
      status: "new",
      evidence: {},
      firstSeen: "2026-11-01T10:00:00Z",
      lastSeen: "2026-12-01T10:00:00Z",
      lastCheckedAt: null,
      lastCheckResult: null,
      resolvedAt: null,
      fix: "Delete the DNS record.",
      history: [],
    },
  ],
};

function render(data: [unknown[], unknown][]) {
  const client = new QueryClient();
  client.setQueryData(["/api/orgs"], []);
  for (const [key, value] of data) client.setQueryData(key, value);
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <ReportsPanel />
    </QueryClientProvider>,
  );
}

describe("reports", () => {
  it("has its own dashboard tab", () => {
    expect(toDashboardTab("#reports")).toBe("reports");
  });

  it("builds URLs per scope, period and format", () => {
    expect(domainsUrl("personal")).toBe("/api/reports/domains");
    expect(domainsUrl("t1")).toBe("/api/reports/domains?teamId=t1");
    expect(reportUrl("example.com", "personal", 90)).toBe("/api/reports/domains/example.com?days=90");
    expect(reportUrl("example.com", "t1", 30, "md")).toBe("/api/reports/domains/example.com?teamId=t1&days=30&format=md");
    expect(reportUrl("example.com", "personal", 90, "json")).toBe(
      "/api/reports/domains/example.com?days=90&format=json&download=1",
    );
  });

  it("summarises severities and warns about checks that didn't finish", () => {
    expect(severityBreakdown(report.summary)).toBe("1 high, 1 medium");
    expect(severityBreakdown({ ...report.summary, unresolved: [] })).toBe("none");
    expect(gapWarning(report.summary)).toBe(
      "The last scan couldn't finish the JavaScript check. Issues there may be missing.",
    );
    expect(gapWarning({ ...report.summary, lastScanGaps: [] })).toBeNull();
    expect(gapWarning({ ...report.summary, lastScanGaps: ["email", "files"] })).toBe(
      "The last scan couldn't finish the email check or the exposed-files check (verified domains only). Issues there may be missing.",
    );
    expect(gapWarning({ ...report.summary, lastScanGaps: ["tls"] })).toBe(
      "The last scan couldn't finish the TLS certificate check. Issues there may be missing.",
    );
    expect(gapWarning({ ...report.summary, lastScanGaps: ["cve"] })).toBe(
      "The last scan couldn't finish the known-vulnerabilities (CVE) check. Issues there may be missing.",
    );
  });

  it("draws the trend oldest first, scaled to the busiest scan", () => {
    expect(trend(report.runs)).toEqual([
      { id: "r1", at: "2026-11-01T10:00:00Z", detected: 4, height: 100, incomplete: false },
      { id: "r2", at: "2026-12-01T10:00:00Z", detected: 2, height: 50, incomplete: true },
    ]);
  });

  it("says when there's nothing to report", () => {
    const html = render([[[domainsUrl("personal")], { domains: [] }]]);
    expect(html).toContain("Nothing to report yet");
  });

  it("shows the first domain's report with its downloads", () => {
    const html = render([
      [[domainsUrl("personal")], { domains: [{ domain: "example.com", lastScanAt: null, unresolved: 2, verified: true }] }],
      [[reportUrl("example.com", "personal", 90)], report],
    ]);
    expect(html).toContain('data-testid="report-view"');
    expect(html).toContain("2 unresolved issues on example.com");
    expect(html).toContain("couldn&#x27;t finish the JavaScript check");
    expect(html).toContain("Possible subdomain takeover of old.example.com");
    expect(html).toContain('data-testid="report-trend"');
    expect(html).toContain('href="/api/reports/domains/example.com?days=90&amp;format=md"');
    expect(html).toContain('href="/api/reports/domains/example.com?days=90&amp;format=html"');
    expect(html).toContain('target="_blank"');
    expect(html).toContain("Printable page");
  });
});
