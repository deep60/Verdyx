/**
 * The website security grade the site checks return (`securityGrade` in the
 * web-intel report). Read from the API, so every field is checked rather than
 * trusted, and an older report without a grade reads as `null`.
 */

import { GRADES, SEVERITIES, type AuditSeverity, type Grade } from "@/lib/apk-audit";
import type { GradeFinding } from "@/components/grade-parts";

export type SiteCategory =
  | "transport"
  | "headers"
  | "cookies"
  | "email"
  | "components"
  | "disclosure"
  | "exposure";

export const CATEGORY_LABEL: Record<SiteCategory, string> = {
  transport: "HTTPS & TLS",
  headers: "Headers",
  cookies: "Cookies",
  email: "Email",
  components: "Software",
  disclosure: "Disclosure",
  exposure: "Exposure",
};

export interface SiteGrade {
  grade: Grade | null;
  score: number | null;
  label: string;
  note: string | null;
  findings: GradeFinding[];
  passed: string[];
  notChecked: { id: string; reason: string }[];
}

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

const SEVERITY_ORDER: Record<AuditSeverity, number> = { high: 0, medium: 1, low: 2, info: 3 };

/** The grade in a site report, or `null` when the report has none. */
export function readSiteGrade(report: unknown): SiteGrade | null {
  if (!isObj(report) || !isObj(report.securityGrade)) return null;
  const g = report.securityGrade;
  const grade = GRADES.find((x) => x === g.grade) ?? null;
  const score = typeof g.score === "number" && g.score >= 0 && g.score <= 100 ? Math.round(g.score) : null;

  const findings: GradeFinding[] = arr(g.findings)
    .filter(isObj)
    .map((f) => {
      const severity = SEVERITIES.find((s) => s === f.severity) ?? "info";
      const category = str(f.category) as SiteCategory;
      return {
        id: str(f.id) || str(f.title),
        title: str(f.title),
        severity,
        tag: CATEGORY_LABEL[category] ?? "",
        risk: str(f.risk),
        fix: str(f.fix),
        evidence: arr(f.evidence).filter((e): e is string => typeof e === "string"),
      };
    })
    .filter((f) => f.title)
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  return {
    grade,
    score,
    label: str(g.label),
    note: str(g.note) || null,
    findings,
    passed: arr(g.passed)
      .filter(isObj)
      .map((p) => str(p.title))
      .filter(Boolean),
    notChecked: arr(g.notChecked)
      .filter(isObj)
      .map((n) => ({ id: str(n.id), reason: str(n.reason) }))
      .filter((n) => n.reason),
  };
}

/** "3 to fix: 1 medium, 2 low" — counts only findings that cost points. */
export function fixSummary(findings: GradeFinding[]): string {
  const counted = findings.filter((f) => f.severity !== "info");
  if (counted.length === 0) return "Nothing to fix";
  const parts = (["high", "medium", "low"] as const)
    .map((s) => [s, counted.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${n} ${s}`);
  return `${counted.length} to fix: ${parts.join(", ")}`;
}
