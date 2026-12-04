// Types and wording for domain reports (components/reports-panel.tsx).
// The server builds the report in backend/api-gateway/src/handlers/reports.rs.

import type { FindingStatus, Severity } from "@/lib/findings";

export const REPORT_DOMAINS = "/api/reports/domains";

export type ReportFormat = "json" | "md" | "csv" | "html";

export const PERIODS = [30, 90, 365] as const;
export const DEFAULT_PERIOD = 90;

export const PERIOD_LABELS: Record<number, string> = {
  30: "Last 30 days",
  90: "Last 90 days",
  365: "Last 12 months",
};

export interface ReportDomain {
  domain: string;
  lastScanAt: string | null;
  unresolved: number;
  verified: boolean;
}

export interface ReportEvent {
  kind: string;
  by: string;
  from: string | null;
  to: string | null;
  note: string | null;
  at: string;
}

export interface ReportFinding {
  id: string;
  kind: string;
  asset: string;
  title: string;
  severity: Severity;
  confidence: string;
  status: FindingStatus;
  evidence: Record<string, unknown>;
  firstSeen: string;
  lastSeen: string;
  lastCheckedAt: string | null;
  lastCheckResult: string | null;
  resolvedAt: string | null;
  fix: string;
  history: ReportEvent[];
}

export interface ReportRun {
  id: string;
  startedAt: string;
  status: "complete" | "incomplete";
  incomplete: string[];
  detected: number;
  new: number;
  reopened: number;
  subdomainsLive: number;
  subdomainsTruncated: boolean;
  scannerVersion: string;
}

export interface ReportSummary {
  headline: string;
  unresolved: [Severity, number][];
  unresolvedTotal: number;
  byStatus: [FindingStatus, number][];
  foundInPeriod: number;
  resolvedInPeriod: number;
  reopenedInPeriod: number;
  medianDaysToResolve: number | null;
  oldestUnresolvedSince: string | null;
  scansInPeriod: number;
  lastScanAt: string | null;
  lastScanGaps: string[];
}

export interface Report {
  format: string;
  domain: string;
  owner: string;
  teamId: string | null;
  verified: boolean;
  generatedAt: string;
  periodDays: number;
  periodStart: string;
  coverage: string;
  summary: ReportSummary;
  runs: ReportRun[];
  findings: ReportFinding[];
}

function query(params: Record<string, string | number | undefined>): string {
  const q = Object.entries(params)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`)
    .join("&");
  return q ? `?${q}` : "";
}

const teamParam = (scope: string) => (scope === "personal" ? undefined : scope);

export function domainsUrl(scope: string): string {
  return `${REPORT_DOMAINS}${query({ teamId: teamParam(scope) })}`;
}

/** The report's URL. The JSON one (no format) is what the console shows. */
export function reportUrl(domain: string, scope: string, days: number, format?: ReportFormat): string {
  return `${REPORT_DOMAINS}/${encodeURIComponent(domain)}${query({
    teamId: teamParam(scope),
    days,
    format,
    download: format === "json" ? 1 : undefined,
  })}`;
}

export const DOWNLOADS: { format: ReportFormat; label: string; hint: string }[] = [
  { format: "html", label: "Printable page", hint: "Opens a page to print or save as PDF, for sharing with people outside Verdyx." },
  { format: "md", label: "Markdown", hint: "The full report as text, for tickets, wikis and pentest write-ups." },
  { format: "csv", label: "CSV", hint: "One row per issue, for spreadsheets." },
  { format: "json", label: "JSON", hint: "Everything in the report, for your own tools." },
];

export function checkName(c: string): string {
  if (c === "subdomains") return "subdomain discovery";
  if (c === "javascript") return "the JavaScript check";
  if (c === "email") return "the email check";
  if (c === "files") return "the exposed-files check (verified domains only)";
  if (c === "tls") return "the TLS certificate check";
  if (c === "cve") return "the known-vulnerabilities (CVE) check";
  return c;
}

/** "2 high, 1 medium", or "none". */
export function severityBreakdown(s: ReportSummary): string {
  return s.unresolved.length ? s.unresolved.map(([sev, n]) => `${n} ${sev}`).join(", ") : "none";
}

/** The warning to show when the last scan didn't finish, or null. */
export function gapWarning(s: ReportSummary): string | null {
  if (!s.lastScanGaps.length) return null;
  return `The last scan couldn't finish ${s.lastScanGaps.map(checkName).join(" or ")}. Issues there may be missing.`;
}

/** Bar heights (0–100) for issues seen per scan, oldest first. */
export function trend(runs: ReportRun[]): { id: string; at: string; detected: number; height: number; incomplete: boolean }[] {
  const oldestFirst = [...runs].reverse();
  const max = Math.max(1, ...oldestFirst.map((r) => r.detected));
  return oldestFirst.map((r) => ({
    id: r.id,
    at: r.startedAt,
    detected: r.detected,
    height: Math.round((r.detected / max) * 100),
    incomplete: r.incomplete.length > 0,
  }));
}

export function shortDate(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}
