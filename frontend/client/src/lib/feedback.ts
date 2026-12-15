/**
 * Reports of wrong verdicts, and the site owner's review of them. Matches
 * `handlers::feedback` in the gateway.
 */

import { NIL_ID, type ScanAccessInput } from "@/lib/privacy";

export type ShouldBe = "malicious" | "safe";
export type ReportStatus = "open" | "confirmed" | "rejected";
export type ExampleKind = "pe" | "url" | "none";

/** The caller's own report on a scan. */
export interface VerdictReport {
  id: string;
  shouldBe: ShouldBe;
  status: ReportStatus;
  createdAt: string;
  decidedAt: string | null;
}

export interface AdminVerdictReport {
  id: string;
  submissionId: string;
  shouldBe: ShouldBe;
  reason: string;
  status: ReportStatus;
  createdAt: string;
  scan: { type: string; target: string; verdict: string | null; confidence: number | null };
  engines: { name: string; verdict: string; confidence: number | null }[];
  reporter: string | null;
  /** Why confirming won't save an example, when it won't. */
  preview: string | null;
}

export interface Decision {
  status: ReportStatus;
  exampleKind: ExampleKind | null;
  exampleNote: string | null;
}

export interface EvidenceSource {
  name: string;
  status: "listed" | "not listed" | "unavailable";
  detail: string;
}

export const REASON_MIN = 10;
export const REASON_MAX = 1000;

/** Characters in a trimmed reason, counted like the server (code points, not UTF-16 units). */
export function reasonLength(reason: string): number {
  return Array.from(reason.trim()).length;
}

export function validReason(reason: string): boolean {
  const n = reasonLength(reason);
  return n >= REASON_MIN && n <= REASON_MAX;
}

export function reportBody(shouldBe: ShouldBe, reason: string) {
  return { shouldBe, reason: reason.trim() };
}

/** Signed-in people may report any scan made while signed in. The server checks again. */
export function canReport(scan: ScanAccessInput, userId: string | undefined): boolean {
  return Boolean(userId) && Boolean(scan.submitterId) && scan.submitterId !== NIL_ID;
}

export function reportStatusLabel(status: ReportStatus): string {
  return { open: "Report open", confirmed: "Report confirmed", rejected: "Report rejected" }[status];
}

export const reportPath = (submissionId: string) => `/api/submissions/${submissionId}/report`;
export const myReportPath = reportPath;
export const adminReportsPath = (status: ReportStatus) => `/api/admin/verdict-reports?status=${status}`;
export const evidencePath = (id: string) => `/api/admin/verdict-reports/${id}/evidence`;
export const decisionPath = (id: string) => `/api/admin/verdict-reports/${id}/decision`;
export const exportPath = (model: "pe" | "url") => `/api/admin/verdict-reports/export?model=${model}`;

export function decisionBody(decision: "confirm" | "reject") {
  return { decision };
}

/** One line telling the owner what a decision did. */
export function decisionMessage(d: Decision): string {
  if (d.status === "rejected") return "Rejected.";
  if (d.exampleKind === "pe" || d.exampleKind === "url") return "Confirmed. A training example was saved.";
  return `Confirmed. No training example${d.exampleNote ? `: ${d.exampleNote}` : ""}.`;
}

/** The caller's report on a scan, or null when there is none (404). */
export async function fetchMyReport(submissionId: string): Promise<VerdictReport | null> {
  const res = await fetch(reportPath(submissionId), { credentials: "include" });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`${res.status}`);
  return (await res.json()) as VerdictReport;
}
