// Types, labels and rules for findings (components/findings-panel.tsx).
// The rules mirror `manual_transition` in backend/api-gateway/src/handlers/findings.rs;
// the server enforces them, this only decides which buttons to show.

import type { ScanChanges } from "@/lib/scan-history";

export const FINDINGS = "/api/findings";

export type FindingStatus =
  | "new"
  | "confirmed"
  | "fixed"
  | "resolved"
  | "false_positive"
  | "accepted_risk"
  | "reopened";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  teamId: string | null;
  teamName: string | null;
  kind:
    | "subdomain_takeover"
    | "exposed_key"
    | "email_spoofing"
    | "exposed_file"
    | "tls_certificate"
    | "vulnerable_component";
  rootDomain: string;
  asset: string;
  title: string;
  severity: Severity;
  confidence: string;
  status: FindingStatus;
  evidence: Record<string, unknown>;
  firstSeen: string;
  lastSeen: string;
  lastCheckedAt: string | null;
  lastCheckResult: "present" | "absent" | "inconclusive" | null;
  /** The owner has verified the domain in Assets. */
  verified?: boolean;
}

export interface FindingEvent {
  kind: "detected" | "seen_again" | "status" | "retest";
  by: "person" | "verdyx";
  from: FindingStatus | null;
  to: FindingStatus | null;
  note: string | null;
  evidence: Record<string, unknown> | null;
  at: string;
}

export interface FindingDetail extends Finding {
  history: FindingEvent[];
  yourRole: string;
}

export interface FindingList {
  findings: Finding[];
  counts: Partial<Record<FindingStatus, number>>;
}

export interface ScanResult {
  scanId?: string;
  status?: "complete" | "incomplete";
  changes?: ScanChanges | null;
  rootDomain: string;
  detected: number;
  new: number;
  seenAgain: number;
  reopened: number;
  incomplete: string[];
}

export const STATUS_LABELS: Record<FindingStatus, string> = {
  new: "New",
  confirmed: "Confirmed",
  fixed: "Fixed, not verified",
  resolved: "Resolved",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  reopened: "Reopened",
};

/** Groups for the filter: what needs work, what waits for a retest, what's closed. */
export const STATUS_GROUPS: { key: string; label: string; statuses: FindingStatus[] }[] = [
  { key: "open", label: "Open", statuses: ["new", "confirmed", "reopened"] },
  { key: "fixed", label: "Waiting for retest", statuses: ["fixed"] },
  { key: "resolved", label: "Resolved", statuses: ["resolved"] },
  { key: "closed", label: "Closed", statuses: ["false_positive", "accepted_risk"] },
];

export function groupCount(counts: FindingList["counts"], statuses: FindingStatus[]): number {
  return statuses.reduce((n, s) => n + (counts[s] ?? 0), 0);
}

export interface Action {
  to: FindingStatus;
  label: string;
  needsNote: boolean;
}

const OPEN: FindingStatus[] = ["new", "confirmed", "reopened"];

/** The state changes a person may make. Nobody resolves a finding by hand. */
export function actionsFor(status: FindingStatus, role: string): Action[] {
  if (role === "viewer") return [];
  if (OPEN.includes(status)) {
    const out: Action[] = [];
    if (status !== "confirmed") out.push({ to: "confirmed", label: "Confirm", needsNote: false });
    out.push({ to: "fixed", label: "Mark fixed", needsNote: false });
    out.push({ to: "false_positive", label: "False positive", needsNote: true });
    if (role === "owner" || role === "admin") {
      out.push({ to: "accepted_risk", label: "Accept risk", needsNote: true });
    }
    return out;
  }
  return [{ to: "reopened", label: "Reopen", needsNote: false }];
}

/**
 * A label for findings that are a match on a version, not a tested issue,
 * or null. They must never read as confirmed vulnerabilities.
 */
export function unconfirmedLabel(f: Pick<Finding, "kind" | "confidence">): string | null {
  if (f.kind !== "vulnerable_component") return null;
  return f.confidence === "version-match"
    ? "Unconfirmed: library version match"
    : "Unconfirmed: server version match";
}

export function canRetest(role: string): boolean {
  return role !== "viewer";
}

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export function severityClass(s: Severity): string {
  switch (s) {
    case "critical":
    case "high":
      return "border-destructive/40 bg-destructive/10 text-destructive";
    case "medium":
      return "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400";
    default:
      return "border-border bg-muted/40 text-muted-foreground";
  }
}

const CHECK_LABELS = { present: "Still there", absent: "Gone", inconclusive: "Couldn't check" } as const;

export function checkLabel(r: Finding["lastCheckResult"]): string | null {
  return r ? CHECK_LABELS[r] : null;
}

/** One line for an entry in a finding's history. */
export function eventLabel(e: FindingEvent): string {
  const who = e.by === "verdyx" ? "Verdyx" : "Someone";
  const to = e.to ? STATUS_LABELS[e.to] : null;
  switch (e.kind) {
    case "detected":
      return "Verdyx detected it";
    case "seen_again":
      return to ? `A new scan found it again: ${to}` : "A new scan found it again";
    case "retest":
      return [`Retested: ${e.note ?? ""}`.trim(), to ? `Now ${to}.` : ""].filter(Boolean).join(" ");
    case "status":
      return `${who} changed it to ${to ?? "?"}`;
  }
}

/** What a scan did, in one sentence. */
export function scanSummary(r: ScanResult): string {
  if (r.detected === 0) {
    return r.incomplete.length
      ? `No issues found on ${r.rootDomain}, but the ${r.incomplete.join(" and ")} check didn't finish, so this isn't a clean result.`
      : `No takeover risks or exposed keys found on ${r.rootDomain}.`;
  }
  const parts = [`${r.new} new`];
  if (r.seenAgain) parts.push(`${r.seenAgain} already tracked`);
  if (r.reopened) parts.push(`${r.reopened} reopened`);
  return `${r.detected} on ${r.rootDomain}: ${parts.join(", ")}.`;
}
