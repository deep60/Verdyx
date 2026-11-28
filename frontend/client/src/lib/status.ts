// The public status page (verdyx.dev/status), from GET /api/status
// (backend/api-gateway/src/services/status.rs).

export type Overall = "operational" | "degraded" | "partial_outage" | "major_outage" | "maintenance";
export type ComponentState = "operational" | "degraded" | "outage" | "maintenance" | "unknown";
export type Impact = "minor" | "major" | "maintenance";
export type IncidentStatus = "scheduled" | "investigating" | "identified" | "monitoring" | "resolved";

export interface StatusDay {
  date: string;
  /** Percent up that day; null before checking began. */
  uptime: number | null;
}

export interface StatusComponent {
  id: string;
  name: string;
  status: ComponentState;
  since: string;
  uptime90: number | null;
  uptimeMonth: number | null;
  days: StatusDay[];
}

export interface IncidentUpdate {
  status: IncidentStatus;
  message: string;
  at: string;
}

export interface Incident {
  id: string;
  title: string;
  impact: Impact;
  status: IncidentStatus;
  components: string[];
  startsAt: string;
  resolvedAt: string | null;
  updates: IncidentUpdate[];
}

export interface StatusData {
  status: Overall;
  updatedAt: string;
  components: StatusComponent[];
  incidents: { active: Incident[]; scheduled: Incident[]; recent: Incident[] };
  sla: { target: number };
}

export const STATUS_QUERY = "/api/status";
/** The page refreshes this often, in milliseconds. */
export const REFRESH_MS = 60_000;

export type Tone = "ok" | "warning" | "danger" | "info" | "muted";

export const OVERALL: Record<Overall, { text: string; tone: Tone }> = {
  operational: { text: "All systems operational", tone: "ok" },
  degraded: { text: "Some systems are slow or partly unavailable", tone: "warning" },
  partial_outage: { text: "Part of Verdyx is down", tone: "danger" },
  major_outage: { text: "Verdyx is down", tone: "danger" },
  maintenance: { text: "Maintenance in progress", tone: "info" },
};

export const COMPONENT_STATE: Record<ComponentState, { text: string; tone: Tone }> = {
  operational: { text: "Operational", tone: "ok" },
  degraded: { text: "Degraded", tone: "warning" },
  outage: { text: "Outage", tone: "danger" },
  maintenance: { text: "Maintenance", tone: "info" },
  unknown: { text: "Not checked recently", tone: "muted" },
};

export const IMPACT_LABEL: Record<Impact, string> = {
  minor: "Minor",
  major: "Major",
  maintenance: "Maintenance",
};

export const INCIDENT_STATUS_LABEL: Record<IncidentStatus, string> = {
  scheduled: "Scheduled",
  investigating: "Investigating",
  identified: "Identified",
  monitoring: "Monitoring",
  resolved: "Resolved",
};

/** Text and background classes for a tone; text is darker on the light theme. */
export const TONE_CLASS: Record<Tone, { text: string; bg: string; border: string }> = {
  ok: { text: "text-emerald-700 dark:text-emerald-400", bg: "bg-emerald-500", border: "border-emerald-500/40" },
  warning: { text: "text-amber-700 dark:text-amber-400", bg: "bg-amber-500", border: "border-amber-500/40" },
  danger: { text: "text-red-700 dark:text-red-400", bg: "bg-red-500", border: "border-red-500/40" },
  info: { text: "text-sky-700 dark:text-sky-400", bg: "bg-sky-500", border: "border-sky-500/40" },
  muted: { text: "text-muted-foreground", bg: "bg-muted", border: "border-border" },
};

/** A day's bar colour: green from 99.9%, amber from 99%, red below. */
export function dayTone(uptime: number | null): Tone {
  if (uptime === null) return "muted";
  if (uptime >= 99.9) return "ok";
  if (uptime >= 99) return "warning";
  return "danger";
}

/** "99.98%", "100%", or "–" when there's no data yet. */
export function formatUptime(u: number | null): string {
  if (u === null) return "–";
  return u === 100 ? "100%" : `${u.toFixed(2)}%`;
}

/** "28 Nov 2026" */
export function formatDay(iso: string): string {
  const d = new Date(`${iso.slice(0, 10)}T00:00:00Z`);
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

/** "28 Nov, 14:05 UTC" */
export function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const date = d.toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  const time = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" });
  return `${date}, ${time} UTC`;
}

/** "2 h 15 min", for how long an incident lasted. */
export function formatDuration(fromIso: string, toIso: string): string {
  const mins = Math.max(0, Math.round((new Date(toIso).getTime() - new Date(fromIso).getTime()) / 60_000));
  if (mins < 60) return `${mins} min`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  if (h < 48) return m ? `${h} h ${m} min` : `${h} h`;
  return `${Math.round(h / 24)} days`;
}

/** Component names for an incident's ids; "All of Verdyx" when it lists none. */
export function affected(ids: string[], components: { id: string; name: string }[]): string {
  if (ids.length === 0) return "All of Verdyx";
  return ids.map((id) => components.find((c) => c.id === id)?.name ?? id).join(", ");
}

// ── Administrators: posting incidents ──────────────────────────────────

export interface IncidentForm {
  title: string;
  impact: Impact;
  status: Exclude<IncidentStatus, "resolved">;
  components: string[];
  message: string;
  /** For scheduled maintenance, from an <input type="datetime-local">, in UTC. */
  startsAt: string;
}

export const EMPTY_INCIDENT: IncidentForm = {
  title: "",
  impact: "minor",
  status: "investigating",
  components: [],
  message: "",
  startsAt: "",
};

/** The request body for POST /api/admin/status/incidents, or what's wrong. The gateway checks again. */
export function incidentBody(f: IncidentForm, now = new Date()): { body: Record<string, unknown> } | { error: string } {
  const title = f.title.trim();
  if (!title || title.length > 200) return { error: "Give the incident a title of up to 200 characters." };
  if (!f.message.trim()) return { error: "Write the first update." };
  if (f.message.trim().length > 5000) return { error: "The update can be at most 5,000 characters." };
  const body: Record<string, unknown> = {
    title,
    impact: f.impact,
    status: f.status,
    components: f.components,
    message: f.message.trim(),
  };
  if (f.status === "scheduled") {
    if (f.impact !== "maintenance") return { error: "Only maintenance can be scheduled." };
    const start = new Date(`${f.startsAt}:00Z`);
    if (!f.startsAt || Number.isNaN(start.getTime()) || start <= now) {
      return { error: "Scheduled maintenance needs a start time in the future (UTC)." };
    }
    body.startsAt = start.toISOString();
  }
  return { body };
}
