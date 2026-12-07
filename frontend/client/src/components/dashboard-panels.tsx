import { ArrowUpRight } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import type { ApiEngine, ApiStats } from "@/lib/api-types";
import type { ScanCounts } from "@/lib/profile";
import { useCountUp } from "@/hooks/use-count-up";
import { type EngineState, engineState, engineSummary, verdictMix } from "@/lib/dashboard";

const DOT: Record<EngineState, string> = {
  online: "bg-success",
  advisory: "bg-warning",
  off: "bg-muted-foreground/50",
};

const STATE_LABEL: Record<EngineState, string> = {
  online: "Voting",
  advisory: "Advisory",
  off: "Off",
};

function Eyebrow({ children }: { children: React.ReactNode }) {
  return <p className="font-mono text-[11px] uppercase tracking-[0.18em] text-muted-foreground">{children}</p>;
}

// ─── Header status ──────────────────────────────────────────────

export function SystemStatus({
  engines,
  enginesLoading,
  live,
}: {
  engines: ApiEngine[];
  enginesLoading: boolean;
  live: boolean;
}) {
  const sum = engineSummary(engines);
  const voting = sum.online;
  const healthy = sum.total > 0 && sum.off === 0;
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs" data-testid="system-status">
      <a
        href="#engines"
        className="inline-flex items-center gap-2 rounded-md border border-border bg-card px-2.5 py-1.5 transition-colors hover:border-foreground/40"
      >
        <span
          className={cn(
            "h-2 w-2 rounded-full",
            enginesLoading ? "bg-muted-foreground/50" : healthy ? "bg-success" : "bg-warning",
          )}
        />
        {enginesLoading
          ? "Checking engines"
          : sum.total === 0
            ? "Engines unavailable"
            : `${voting} of ${sum.total} engines voting`}
      </a>
      <span
        className="inline-flex items-center gap-2 rounded-md border border-border bg-card px-2.5 py-1.5"
        title="Results arrive without a reload"
      >
        <span className={cn("h-2 w-2 rounded-full", live ? "animate-pulse bg-success" : "bg-muted-foreground/50")} />
        {live ? "Live" : "Refreshing every 30s"}
      </span>
    </div>
  );
}

// ─── Numbers ────────────────────────────────────────────────────

function Counter({ n, suffix = "" }: { n: number; suffix?: string }) {
  const shown = useCountUp(n);
  return (
    <>
      {shown.toLocaleString()}
      {suffix}
    </>
  );
}

function Tile({
  label,
  value,
  suffix,
  sub,
  tone,
  loading,
  live,
}: {
  label: string;
  value: string | number;
  suffix?: string;
  sub: string;
  tone?: "threat";
  loading?: boolean;
  /** Something is happening right now: show the live dot. */
  live?: boolean;
}) {
  return (
    <div className="flex min-w-0 flex-col justify-between gap-3 bg-card p-4 transition-colors duration-300 hover:bg-muted/20 sm:p-5">
      <div className="flex items-center gap-2">
        <Eyebrow>{label}</Eyebrow>
        {live && <span className="h-1.5 w-1.5 rounded-full bg-mark motion-safe:animate-pulse" aria-hidden />}
      </div>
      {loading ? (
        <Skeleton className="h-8 w-16" />
      ) : (
        <p
          className={cn(
            "font-mono text-3xl tabular-nums tracking-tight",
            tone === "threat" && Number(value) > 0 && "text-destructive",
          )}
        >
          {typeof value === "number" ? <Counter n={value} suffix={suffix} /> : value}
        </p>
      )}
      <p className="truncate text-xs text-muted-foreground">{sub}</p>
    </div>
  );
}

/** The signed-in analyst's own numbers. Platform-wide ones live in "Across Verdyx". */
export function KpiStrip({ counts, loading }: { counts: ScanCounts; loading: boolean }) {
  const threats = counts.malicious + counts.suspicious;
  const rate = counts.total > 0 ? Math.round((threats / counts.total) * 100) : null;
  return (
    <Card className="grid grid-cols-2 gap-px overflow-hidden bg-border" data-testid="kpi-strip">
      <Tile label="Your scans" value={counts.total} sub={`${counts.thisWeek} in the last 7 days`} loading={loading} />
      <Tile
        label="Threats caught"
        value={threats}
        sub={threats > 0 ? `${counts.malicious} malicious · ${counts.suspicious} suspicious` : "Nothing caught yet"}
        tone="threat"
        loading={loading}
      />
      <Tile
        label="Threat rate"
        value={rate === null ? "—" : rate}
        suffix="%"
        sub={rate === null ? "After your first scan" : `${counts.clean} came back clean`}
        loading={loading}
      />
      <Tile
        label="Running now"
        value={counts.running}
        sub={counts.running > 0 ? "Results appear here as they finish" : "Nothing in progress"}
        loading={loading}
        live={counts.running > 0}
      />
    </Card>
  );
}

// ─── Engines ────────────────────────────────────────────────────

export function EngineHealth({ engines, loading, error }: { engines: ApiEngine[]; loading: boolean; error: boolean }) {
  const sum = engineSummary(engines);
  const order: Record<EngineState, number> = { online: 0, advisory: 1, off: 2 };
  const sorted = [...engines].sort((a, b) => order[engineState(a)] - order[engineState(b)]);
  return (
    <Card className="overflow-hidden" id="engines" data-testid="engine-health">
      <div className="flex items-center justify-between border-b border-border px-5 py-4">
        <div>
          <h2 className="text-sm font-medium">Engines</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {loading
              ? "Checking…"
              : error
                ? "Couldn't reach the analysis engine"
                : `${sum.online} voting · ${sum.advisory} advisory · ${sum.off} off`}
          </p>
        </div>
        {sum.total > 0 && (
          <div className="flex h-1.5 w-24 overflow-hidden rounded-full bg-muted" aria-hidden>
            <span
              className="bg-success transition-[width] duration-700 ease-expo-out"
              style={{ width: `${(sum.online / sum.total) * 100}%` }}
            />
            <span
              className="bg-warning transition-[width] duration-700 ease-expo-out"
              style={{ width: `${(sum.advisory / sum.total) * 100}%` }}
            />
          </div>
        )}
      </div>
      {loading ? (
        <div className="space-y-3 p-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} className="h-4 w-full" />
          ))}
        </div>
      ) : (
        <ul className="grid gap-px bg-border sm:grid-cols-2">
          {sorted.map((e) => {
            const state = engineState(e);
            return (
              <li
                key={e.id}
                className="flex min-w-0 items-center gap-2.5 bg-card px-4 py-2.5 transition-colors hover:bg-muted/20"
                title={`${e.name}: ${STATE_LABEL[engineState(e)]}`}
              >
                <span className={cn("h-2 w-2 shrink-0 rounded-full", DOT[state])} aria-hidden />
                <span className="min-w-0 flex-1 truncate text-sm">{e.name}</span>
                <span
                  className={cn(
                    "font-mono text-[11px] uppercase tracking-wider",
                    state === "online"
                      ? "text-muted-foreground"
                      : state === "advisory"
                        ? "text-warning"
                        : "text-muted-foreground/70",
                  )}
                >
                  {state === "online" ? null : STATE_LABEL[state]}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

// ─── Verdicts across Verdyx ─────────────────────────────────────

export function VerdictMixCard({
  stats,
  loading,
  onOpenAnalytics,
}: {
  stats: ApiStats | undefined;
  loading: boolean;
  onOpenAnalytics: () => void;
}) {
  const mix = verdictMix(stats);
  const rows = mix
    ? [
        { label: "Malicious", n: mix.malicious, bar: "bg-destructive" },
        { label: "Suspicious", n: mix.suspicious, bar: "bg-warning" },
        { label: "Clean", n: mix.clean, bar: "bg-success/70" },
      ]
    : [];
  return (
    <Card className="p-5" data-testid="verdict-mix">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-medium">Across Verdyx</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {mix
              ? `${mix.total.toLocaleString()} verdicts from every analyst${
                  stats?.avgResponseTime ? ` · ${stats.avgResponseTime} to a verdict, on average` : ""
                }`
              : loading
                ? "Loading…"
                : "No verdicts yet"}
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenAnalytics}
          className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
        >
          Analytics
          <ArrowUpRight className="h-3.5 w-3.5" aria-hidden />
        </button>
      </div>
      {mix && (
        <>
          <div className="mt-4 flex h-2 overflow-hidden rounded-full bg-muted" aria-hidden>
            {rows.map((r) => (
              <span
                key={r.label}
                className={cn(r.bar, "transition-[width] duration-700 ease-expo-out")}
                style={{ width: `${(r.n / mix.total) * 100}%` }}
              />
            ))}
          </div>
          <dl className="mt-4 grid grid-cols-3 gap-2">
            {rows.map((r) => (
              <div key={r.label}>
                <dt className="flex items-center gap-1.5 text-xs text-muted-foreground">
                  <span className={cn("h-1.5 w-1.5 rounded-full", r.bar)} aria-hidden />
                  {r.label}
                </dt>
                <dd className="mt-1 font-mono text-lg tabular-nums">
                  <Counter n={r.n} />
                </dd>
              </div>
            ))}
          </dl>
        </>
      )}
    </Card>
  );
}
