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

/** A provider or outside host a domain started using (asset relationships). */
export interface ThirdParty {
  kind: "provider" | "external_host";
  name: string;
  label: string;
  type: "hosted_on" | "loads_script_from" | "sends_mail_via";
  via: string;
}

export const THIRD_PARTY_USE: Record<ThirdParty["type"], string> = {
  hosted_on: "hosting",
  loads_script_from: "scripts",
  sends_mail_via: "mail",
};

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
  /** Older alerts don't have it. */
  newThirdParties?: ThirdParty[];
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
  newThirdParties: boolean;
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
export function alertHeadline(a: Pick<Alert, "newSubdomains" | "findings" | "newThirdParties">): string {
  const n = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;
  const fresh = a.findings.filter((f) => f.reason === "new").length;
  const back = a.findings.filter((f) => f.reason === "reopened").length;
  const parts: string[] = [];
  if (fresh) parts.push(n(fresh, "new issue", "new issues"));
  if (back) parts.push(n(back, "reopened issue", "reopened issues"));
  if (a.newSubdomains.length) parts.push(n(a.newSubdomains.length, "new live subdomain", "new live subdomains"));
  const third = a.newThirdParties?.length ?? 0;
  if (third) parts.push(n(third, "new third party", "new third parties"));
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
  if (r.newThirdParties) kinds.push("new third parties");
  if (kinds.length === 0) return "Nothing alerts: every kind of change is turned off.";
  const issues = r.newIssues || r.reopened;
  const floor = issues && r.minSeverity !== "info" ? ` Issues alert only at ${r.minSeverity} severity or above.` : "";
  return `Alerts on ${kinds.join(", ")}.${floor}`;
}

// ─── Email (docs/design/alert-email.md) ─────────────────────────────────

export const ALERT_EMAIL = "/api/alerts/email";

export type EmailMode = "off" | "instant" | "daily";

export interface EmailSettings {
  mode: EmailMode;
  digestHour: number;
  quietStart: number | null;
  quietEnd: number | null;
  timezone: string;
}

export interface EmailResponse {
  settings: EmailSettings;
  address: string | null;
  addressVerified: boolean;
  emailAvailable: boolean;
  lastSentAt: string | null;
  lastError: string | null;
}

export const EMAIL_MODE_LABELS: Record<EmailMode, string> = {
  daily: "Daily digest",
  instant: "As they happen",
  off: "Off",
};

export const hourLabel = (h: number) => `${String(h).padStart(2, "0")}:00`;

/** The browser's time zone, or UTC if it can't say. */
export function browserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

/** Why alert email can't reach this person, if it can't. */
export function emailBlocker(r: Pick<EmailResponse, "emailAvailable" | "addressVerified" | "address">): string | null {
  if (!r.emailAvailable) return "Email isn't set up on this server yet, so alerts stay in this inbox.";
  if (!r.address) return "Your account has no email address.";
  if (!r.addressVerified) return `Verify ${r.address} first; alert emails only go to a verified address.`;
  return null;
}

/** What the email settings mean, in a sentence. */
export function emailSummary(s: EmailSettings): string {
  if (s.mode === "off") return "No alert emails.";
  if (s.mode === "daily") return `One email a day at ${hourLabel(s.digestHour)} (${s.timezone}) with the alerts still unread.`;
  const quiet =
    s.quietStart !== null && s.quietEnd !== null && s.quietStart !== s.quietEnd
      ? `, except ${hourLabel(s.quietStart)} to ${hourLabel(s.quietEnd)} (${s.timezone}), when they wait and go out together`
      : "";
  return `An email as alerts arrive${quiet}.`;
}
