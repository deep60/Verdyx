// Types and wording for alerts (components/alerts-panel.tsx).
// The server applies the rules in backend/api-gateway/src/handlers/alerts.rs.

import { describeFingerprint } from "@/lib/scan-history";

export const ALERTS = "/api/alerts";
export const ALERT_RULES = "/api/alerts/rules";

export function alertsUrl(scope: string): string {
  return scope === "personal" ? ALERTS : `${ALERTS}?teamId=${encodeURIComponent(scope)}`;
}

export function rulesUrl(scope: string): string {
  return scope === "personal" ? ALERT_RULES : `${ALERT_RULES}?teamId=${encodeURIComponent(scope)}`;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

export interface AlertItem {
  id: string;
  fingerprint: string;
  title: string;
  severity: Severity;
  reason: "new" | "reopened";
}

export interface Alert {
  id: string;
  teamId: string | null;
  teamName: string | null;
  assetId: string | null;
  scanId: string | null;
  domain: string;
  newSubdomains: string[];
  findings: AlertItem[];
  notCompared: string[];
  topSeverity: Severity | null;
  read: boolean;
  readAt: string | null;
  createdAt: string;
}

export interface AlertList {
  alerts: Alert[];
  unread: number;
  yourRole: string;
}

export interface AlertRules {
  newSubdomains: boolean;
  newIssues: boolean;
  reopened: boolean;
  minSeverity: Severity;
}

export interface RulesResponse {
  rules: AlertRules;
  canEdit: boolean;
  severities: Severity[];
}

export const MIN_SEVERITY_LABELS: Record<Severity, string> = {
  info: "Every issue",
  low: "Low and above",
  medium: "Medium and above",
  high: "High and critical",
  critical: "Critical only",
};

/** One line saying what an alert is about. */
export function alertHeadline(a: Pick<Alert, "newSubdomains" | "findings">): string {
  const n = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;
  const fresh = a.findings.filter((f) => f.reason === "new").length;
  const back = a.findings.filter((f) => f.reason === "reopened").length;
  const parts: string[] = [];
  if (fresh) parts.push(n(fresh, "new issue", "new issues"));
  if (back) parts.push(n(back, "reopened issue", "reopened issues"));
  if (a.newSubdomains.length) parts.push(n(a.newSubdomains.length, "new live subdomain", "new live subdomains"));
  return parts.length ? parts.join(", ") : "Changes found";
}

/** An issue's name, falling back to its fingerprint. */
export function itemName(i: AlertItem): string {
  return i.title || describeFingerprint(i.fingerprint);
}

export function severityClass(s: Severity | null): string {
  switch (s) {
    case "critical":
      return "border-red-500/50 text-red-600 dark:text-red-400";
    case "high":
      return "border-orange-500/50 text-orange-600 dark:text-orange-400";
    case "medium":
      return "border-amber-500/40 text-amber-600 dark:text-amber-400";
    default:
      return "text-muted-foreground";
  }
}

/** What the rules mean, in a sentence. */
export function rulesSummary(r: AlertRules): string {
  const kinds: string[] = [];
  if (r.newIssues) kinds.push("new issues");
  if (r.reopened) kinds.push("reopened issues");
  if (r.newSubdomains) kinds.push("new live subdomains");
  if (kinds.length === 0) return "Nothing alerts: every kind of change is turned off.";
  const issues = r.newIssues || r.reopened;
  const floor = issues && r.minSeverity !== "info" ? ` Issues alert only at ${r.minSeverity} severity or above.` : "";
  return `Alerts on ${kinds.join(", ")}.${floor}`;
}
