/**
 * The security audit the analysis engine adds to an app's report
 * (`metadata.audit` on the Android App Analyzer or the iOS App Analyzer). It
 * describes how the app is built, never whether it is malicious, so nothing
 * here touches the verdict.
 *
 * Reports are read from the API, so every field is checked rather than trusted.
 */

import { APK_ENGINE_NAME } from "@/components/apk-forensics-panel";
import type { ApiAnalysis } from "@/lib/api-types";

export const IOS_ENGINE_NAME = "iOS App Analyzer";

export type AuditPlatform = "android" | "ios";

/** The analysis carrying the app's audit: Android's, else iOS's. */
export function findAuditAnalysis(analyses: ApiAnalysis[]): ApiAnalysis | undefined {
  return (
    analyses.find((a) => a.engine?.name === APK_ENGINE_NAME) ??
    analyses.find((a) => a.engine?.name === IOS_ENGINE_NAME)
  );
}

export function hasAuditAnalysis(analyses: ApiAnalysis[]): boolean {
  return findAuditAnalysis(analyses) !== undefined;
}

export type AuditSeverity = "high" | "medium" | "low" | "info";

export const SEVERITIES: AuditSeverity[] = ["high", "medium", "low", "info"];

export const SEVERITY_LABEL: Record<AuditSeverity, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const GRADES = ["A", "B", "C", "D", "F"] as const;
export type Grade = (typeof GRADES)[number];

export interface AuditFinding {
  id: string;
  title: string;
  severity: AuditSeverity;
  /** OWASP MASVS control group, e.g. MASVS-NETWORK. */
  masvs: string;
  /** What it means for a company deciding whether to allow the app. */
  risk: string;
  /** What the app's developer should change. */
  fix: string;
  evidence: string[];
}

export interface AuditCertificate {
  subject: string;
  issuer: string;
  notBefore: string;
  notAfter: string;
  keyAlgorithm: string;
  keyBits: number | null;
  signatureAlgorithm: string;
  sha256: string;
  schemes: string[];
  debug: boolean;
  expired: boolean;
}

export interface AuditNetwork {
  cleartextBase: boolean | null;
  cleartextDomains: string[];
  userCasOutsideDebug: boolean;
  pinnedDomains: string[];
}

export interface AuditTracker {
  name: string;
  category: string;
}

export interface Audit {
  /** Older reports predate iOS and carry no platform: they are Android. */
  platform: AuditPlatform;
  /** Null when the app couldn't be read well enough to grade. */
  grade: Grade | null;
  score: number | null;
  label: string;
  note: string | null;
  findings: AuditFinding[];
  certificate: AuditCertificate | null;
  network: AuditNetwork | null;
  trackers: AuditTracker[];
}

/** What a report holds for the audit. */
export type AuditState =
  | { kind: "audit"; audit: Audit }
  /** The engine tried and said it couldn't finish. */
  | { kind: "error"; message: string }
  /** Scans made before audits existed, or by an older engine. */
  | { kind: "absent" };

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

const str = (v: unknown): string => (typeof v === "string" ? v : "");

const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length > 0) : [];

function severity(v: unknown): AuditSeverity {
  return SEVERITIES.includes(v as AuditSeverity) ? (v as AuditSeverity) : "info";
}

function finding(raw: unknown): AuditFinding | null {
  if (!isRecord(raw)) return null;
  const title = str(raw.title);
  if (!title) return null;
  return {
    id: str(raw.id) || title,
    title,
    severity: severity(raw.severity),
    masvs: str(raw.masvs),
    risk: str(raw.risk),
    fix: str(raw.fix),
    evidence: strings(raw.evidence),
  };
}

function certificate(raw: unknown): AuditCertificate | null {
  if (!isRecord(raw)) return null;
  const sha256 = str(raw.sha256);
  if (!sha256 && !str(raw.subject)) return null;
  return {
    subject: str(raw.subject),
    issuer: str(raw.issuer),
    notBefore: str(raw.notBefore),
    notAfter: str(raw.notAfter),
    keyAlgorithm: str(raw.keyAlgorithm),
    keyBits: typeof raw.keyBits === "number" ? raw.keyBits : null,
    signatureAlgorithm: str(raw.signatureAlgorithm),
    sha256,
    schemes: strings(raw.schemes),
    debug: raw.debug === true,
    expired: raw.expired === true,
  };
}

function network(raw: unknown): AuditNetwork | null {
  if (!isRecord(raw)) return null;
  return {
    cleartextBase: typeof raw.cleartextBase === "boolean" ? raw.cleartextBase : null,
    cleartextDomains: strings(raw.cleartextDomains),
    userCasOutsideDebug: raw.userCasOutsideDebug === true,
    pinnedDomains: strings(raw.pinnedDomains),
  };
}

/** Worst first; findings of one severity keep the order the engine gave them. */
export function sortFindings(list: AuditFinding[]): AuditFinding[] {
  return [...list].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}

/** Reads `metadata` from the Android or iOS App Analyzer. */
export function readAudit(metadata: unknown): AuditState {
  if (!isRecord(metadata)) return { kind: "absent" };
  const raw = metadata.audit;
  if (!isRecord(raw)) {
    const message = str(metadata.auditError);
    return message ? { kind: "error", message } : { kind: "absent" };
  }
  const grade = GRADES.find((g) => g === raw.grade) ?? null;
  const score = typeof raw.score === "number" && Number.isFinite(raw.score) ? Math.round(raw.score) : null;
  const findings = Array.isArray(raw.findings)
    ? raw.findings.map(finding).filter((f): f is AuditFinding => f !== null)
    : [];
  const trackers = Array.isArray(raw.trackers)
    ? raw.trackers
        .filter(isRecord)
        .map((t) => ({ name: str(t.name), category: str(t.category) || "other" }))
        .filter((t) => t.name)
    : [];
  return {
    kind: "audit",
    audit: {
      platform: raw.platform === "ios" ? "ios" : "android",
      grade,
      score,
      label: str(raw.label) || "Static check, not a MASVS certification",
      note: str(raw.note) || null,
      findings: sortFindings(findings),
      certificate: certificate(raw.certificate),
      network: network(raw.network),
      trackers,
    },
  };
}

export function severityCounts(findings: AuditFinding[]): Record<AuditSeverity, number> {
  const counts: Record<AuditSeverity, number> = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

// ─── One-line summaries, for the closed sections ────────────────

export function certificateSummary(c: AuditCertificate): string {
  const key = c.keyAlgorithm ? `${c.keyAlgorithm}${c.keyBits ? ` ${c.keyBits}` : ""}` : "";
  const schemes = c.schemes.length ? c.schemes.join(", ") : "";
  const valid = c.notAfter ? (c.expired ? `expired ${c.notAfter}` : `valid to ${c.notAfter}`) : "";
  return [c.debug ? "Debug certificate" : "", key, valid, schemes].filter(Boolean).join(" · ");
}

export function networkSummary(n: AuditNetwork): string {
  const traffic =
    n.cleartextBase === true
      ? "Unencrypted traffic allowed"
      : n.cleartextBase === false
        ? "Unencrypted traffic blocked"
        : n.cleartextDomains.length > 0
          ? `Unencrypted allowed for ${n.cleartextDomains.length} ${n.cleartextDomains.length === 1 ? "domain" : "domains"}`
          : "No network config";
  const pins = n.pinnedDomains.length
    ? `${n.pinnedDomains.length} pinned ${n.pinnedDomains.length === 1 ? "domain" : "domains"}`
    : "";
  return [traffic, n.userCasOutsideDebug ? "trusts user-installed CAs" : "", pins].filter(Boolean).join(" · ");
}

/** Trackers by category, biggest group first, then A to Z. */
export function trackerGroups(list: AuditTracker[]): { category: string; names: string[] }[] {
  const by: Record<string, string[]> = {};
  for (const t of list) (by[t.category] ??= []).push(t.name);
  return Object.keys(by)
    .map((category) => ({ category, names: by[category].sort((a, b) => a.localeCompare(b)) }))
    .sort((a, b) => b.names.length - a.names.length || a.category.localeCompare(b.category));
}

export function trackerSummary(list: AuditTracker[]): string {
  if (list.length === 0) return "None found";
  const groups = trackerGroups(list);
  return `${list.length} · ${groups.map((g) => `${g.names.length} ${g.category}`).join(", ")}`;
}
