/**
 * The attack surface the site checks return (`attackSurface` in the web-intel
 * report): how much there is for a tester to look at, not how vulnerable the
 * site is. Read from the API, so every field is checked rather than trusted.
 */

export type SurfaceCategory = "infrastructure" | "application" | "exposure";
export type Priority = "low" | "medium" | "high" | "critical";

export const PRIORITIES: Priority[] = ["low", "medium", "high", "critical"];

export const PRIORITY_LABEL: Record<Priority, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

export const CATEGORY_TITLE: Record<SurfaceCategory, string> = {
  application: "Application",
  infrastructure: "Infrastructure",
  exposure: "Exposure",
};

export interface Lead {
  id: string;
  category: SurfaceCategory;
  title: string;
  points: number;
  evidence: string[];
  test: string;
  guide: string;
}

export interface AttackSurface {
  score: number;
  priority: Priority;
  label: string;
  summary: string;
  top: Lead[];
  leads: Lead[];
  categories: { category: SurfaceCategory; points: number }[];
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const CATEGORIES: SurfaceCategory[] = ["application", "infrastructure", "exposure"];

function readLead(v: unknown): Lead | null {
  if (!isObj(v) || !str(v.title)) return null;
  const category = CATEGORIES.find((c) => c === v.category) ?? "application";
  return {
    id: str(v.id) || str(v.title),
    category,
    title: str(v.title),
    points: typeof v.points === "number" && v.points > 0 ? Math.round(v.points) : 0,
    evidence: arr(v.evidence).filter((e): e is string => typeof e === "string"),
    test: str(v.test),
    guide: str(v.guide),
  };
}

/** The attack surface in a site report, or `null` when it has none. */
export function readAttackSurface(report: unknown): AttackSurface | null {
  if (!isObj(report) || !isObj(report.attackSurface)) return null;
  const a = report.attackSurface;
  if (typeof a.score !== "number") return null;
  const leads = arr(a.leads).map(readLead).filter((l): l is Lead => l !== null);
  return {
    score: Math.max(0, Math.min(100, Math.round(a.score))),
    priority: PRIORITIES.find((p) => p === a.priority) ?? "low",
    label: str(a.label),
    summary: str(a.summary),
    top: arr(a.top).map(readLead).filter((l): l is Lead => l !== null).slice(0, 3),
    leads,
    // Serialised as [category, points] pairs.
    categories: arr(a.categories)
      .map((c) => (Array.isArray(c) ? { category: CATEGORIES.find((x) => x === c[0]), points: c[1] } : null))
      .filter((c): c is { category: SurfaceCategory; points: number } => !!c && !!c.category && typeof c.points === "number"),
  };
}

/** Leads grouped by category, biggest first, empty categories left out. */
export function leadsByCategory(a: AttackSurface): { category: SurfaceCategory; points: number; leads: Lead[] }[] {
  return CATEGORIES.map((category) => ({
    category,
    points: a.categories.find((c) => c.category === category)?.points ?? 0,
    leads: a.leads.filter((l) => l.category === category),
  }))
    .filter((g) => g.leads.length > 0)
    .sort((x, y) => y.points - x.points);
}
