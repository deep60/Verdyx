/**
 * The console's Analytics tab: one source (`/api/analysis/activity`) and one
 * scope for every card and chart, plus per-engine numbers from the published
 * benchmark.
 */
import type { BenchmarkData, Tally } from "@/lib/benchmark";

export type ActivityScope = "mine" | "all";

export interface ActivityTotals {
  scans: number;
  today: number;
  finished: number;
  malicious: number;
  suspicious: number;
  benign: number;
  unknown: number;
  pending: number;
  failed: number;
}

export interface ActivityDay {
  date: string;
  malicious: number;
  suspicious: number;
  benign: number;
  unknown: number;
  pending: number;
  failed: number;
}

export interface Activity {
  scope: ActivityScope;
  timezone: string;
  totals: ActivityTotals;
  avgEngineMs: number | null;
  daily: ActivityDay[];
  hourly: { hour: string; scans: number }[];
  kinds: { kind: string; count: number }[];
}

export function activityUrl(scope: ActivityScope, timezone: string): string {
  return `/api/analysis/activity?scope=${scope}&tz=${encodeURIComponent(timezone)}`;
}

export function browserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

/** Share of finished scans flagged malicious or suspicious, or null with none finished. */
export function flaggedShare(t: ActivityTotals): string | null {
  if (!t.finished) return null;
  return `${(((t.malicious + t.suspicious) / t.finished) * 100).toFixed(1)}%`;
}

/** "2026-11-28" → "28 Nov". The date is already the viewer's day. */
export function dayLabel(date: string): string {
  const [y, m, d] = date.split("-").map(Number);
  if (!y || !m || !d) return date;
  return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    timeZone: "UTC",
  });
}

/** A UTC hour, shown in the viewer's time: "2026-11-28T13:00:00Z" → "18:30" in India. */
export function hourLabel(iso: string, timeZone?: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false, timeZone });
}

export function formatMs(ms: number | null | undefined): string | null {
  if (ms == null || !Number.isFinite(ms) || ms <= 0) return null;
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${Math.round(ms)}ms`;
}

const KIND_LABELS: Record<string, string> = { file: "Files", url: "URLs", email: "Emails" };

export function kindLabel(kind: string): string {
  return KIND_LABELS[kind] ?? kind.charAt(0).toUpperCase() + kind.slice(1);
}

export interface EngineBenchmarkRow {
  name: string;
  /** Which files it's scored on, from the benchmark. */
  scope?: string;
  /** Malware samples this engine was given. */
  samples: number;
  caught: number;
  /** Percent of those samples flagged. */
  caughtPct: number;
  cleanFiles: number;
  falseAlarms: number;
  falseAlarmPct: number;
}

function percent(t: Tally, n: number): number {
  return t.total ? (n / t.total) * 100 : 0;
}

/** Per-engine results from the benchmark run, best catch rate first. */
export function engineBenchmarkRows(data: BenchmarkData): EngineBenchmarkRow[] {
  return data.engines
    .filter((e) => e.malware.total > 0)
    .map((e) => ({
      name: e.name.replace(/^Verdyx /, ""),
      scope: e.scope,
      samples: e.malware.total,
      caught: e.malware.flagged,
      caughtPct: percent(e.malware, e.malware.flagged),
      cleanFiles: e.clean.total,
      falseAlarms: e.clean.flagged,
      falseAlarmPct: percent(e.clean, e.clean.flagged),
    }))
    .sort((a, b) => b.caughtPct - a.caughtPct);
}
