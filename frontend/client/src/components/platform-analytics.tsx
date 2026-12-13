import { useMemo, useState } from "react";
import { Link } from "wouter";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { useQuery } from "@tanstack/react-query";
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from "recharts";
import { Activity as ActivityIcon, AlertTriangle, Clock, FileStack, Shield, Target, Zap } from "lucide-react";
import { StatCardSkeleton } from "@/components/loading-skeleton";
import { InlineErrorState } from "@/components/error-state";
import type { ApiEngine } from "@/lib/api-types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ENGINE_STATE_LABEL, engineState, votingEngines } from "@/lib/engines";
import rawBenchmark from "@/data/benchmark.json";
import { runDate, type BenchmarkData } from "@/lib/benchmark";
import {
  activityUrl,
  browserTimezone,
  dayLabel,
  engineBenchmarkRows,
  flaggedShare,
  formatMs,
  hourLabel,
  kindLabel,
  type Activity,
  type ActivityScope,
} from "@/lib/activity";

const benchmark = rawBenchmark as BenchmarkData;

const tooltipStyle = {
  backgroundColor: "hsl(var(--card))",
  border: "1px solid hsl(var(--border))",
  borderRadius: "var(--radius)",
};

/** Stack order and colours for the verdict chart. */
const OUTCOME_BARS = [
  { key: "malicious", name: "Malicious", color: "hsl(var(--destructive))" },
  { key: "suspicious", name: "Suspicious", color: "hsl(var(--mark))" },
  { key: "benign", name: "Clean", color: "hsl(var(--muted-foreground))" },
  { key: "unknown", name: "No verdict", color: "hsl(var(--accent))" },
  { key: "pending", name: "In progress", color: "hsl(var(--border))" },
] as const;

export function PlatformAnalytics() {
  const [scope, setScope] = useState<ActivityScope>("mine");
  const timezone = useMemo(browserTimezone, []);
  const url = activityUrl(scope, timezone);

  const { data, isLoading, isError } = useQuery<Activity>({ queryKey: [url] });
  const { data: engines = [] } = useQuery<ApiEngine[]>({ queryKey: ["/api/engines"] });

  const daily = useMemo(() => (data?.daily ?? []).map((d) => ({ ...d, label: dayLabel(d.date) })), [data]);
  const hourly = useMemo(
    () => (data?.hourly ?? []).map((h) => ({ ...h, label: hourLabel(h.hour) })),
    [data],
  );
  const kinds = useMemo(() => (data?.kinds ?? []).map((k) => ({ ...k, label: kindLabel(k.kind) })), [data]);
  const engineRows = useMemo(() => engineBenchmarkRows(benchmark), []);

  const voting = votingEngines(engines).length;
  const advisory = engines.filter((e) => engineState(e) === "advisory").length;
  const totals = data?.totals;
  const flagged = totals ? flaggedShare(totals) : null;
  const avg = formatMs(data?.avgEngineMs);
  const whose = scope === "mine" ? "your scans" : "every scan on Verdyx";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">
          Every number on this tab counts <span className="text-foreground">{whose}</span>. Days and hours are in{" "}
          {data?.timezone ?? timezone}.
        </p>
        <div className="flex gap-1.5" role="group" aria-label="Whose scans">
          {(
            [
              ["mine", "My scans"],
              ["all", "All of Verdyx"],
            ] as const
          ).map(([key, label]) => (
            <Button
              key={key}
              size="sm"
              variant={scope === key ? "default" : "outline"}
              onClick={() => setScope(key)}
              aria-pressed={scope === key}
              data-testid={`analytics-scope-${key}`}
            >
              {label}
            </Button>
          ))}
        </div>
      </div>

      {isLoading ? (
        <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-4">
          {[...Array(4)].map((_, i) => (
            <StatCardSkeleton key={i} />
          ))}
        </div>
      ) : isError || !data || !totals ? (
        <InlineErrorState message="The analytics couldn't be loaded. Try again in a moment." />
      ) : (
        <>
          <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-4">
            <Card className="glassmorphism border-primary/20">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardTitle className="text-sm font-medium">Scans</CardTitle>
                <ActivityIcon className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{totals.scans}</div>
                <p className="text-xs text-muted-foreground mt-1">
                  {totals.today} today · {totals.pending} in progress
                  {totals.failed ? ` · ${totals.failed} failed` : ""}
                </p>
              </CardContent>
            </Card>

            <Card className="glassmorphism border-primary/20">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardTitle className="text-sm font-medium">Engines voting</CardTitle>
                <Shield className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{engines.length ? voting : "—"}</div>
                <p className="text-xs text-muted-foreground mt-1">
                  {engines.length
                    ? `of ${engines.length}${advisory ? ` · ${advisory} advisory, not counted` : ""}`
                    : "Engine status unavailable"}
                </p>
              </CardContent>
            </Card>

            <Card className="glassmorphism border-primary/20">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardTitle className="text-sm font-medium">Flagged as threats</CardTitle>
                <AlertTriangle className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold" data-testid="analytics-flagged">
                  {flagged ?? "—"}
                </div>
                <p className="text-xs text-muted-foreground mt-1">
                  {totals.finished
                    ? `${totals.malicious} malicious, ${totals.suspicious} suspicious of ${totals.finished} finished`
                    : "No finished scans yet"}
                </p>
              </CardContent>
            </Card>

            <Card className="glassmorphism border-primary/20">
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardTitle className="text-sm font-medium">Avg engine time</CardTitle>
                <Zap className="h-4 w-4 text-muted-foreground" />
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{avg ?? "—"}</div>
                <p className="mt-1 text-xs text-muted-foreground">
                  {avg ? "Per engine, per scan" : "No engine times recorded yet"}
                </p>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card className="glassmorphism border-primary/20">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5" />
                  Verdicts by day
                </CardTitle>
                <CardDescription>Scans from the last 14 days, by outcome, oldest first</CardDescription>
              </CardHeader>
              <CardContent>
                <ResponsiveContainer width="100%" height={300}>
                  <BarChart data={daily}>
                    <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" vertical={false} />
                    <XAxis
                      dataKey="label"
                      stroke="hsl(var(--muted-foreground))"
                      style={{ fontSize: "11px" }}
                      interval="preserveStartEnd"
                    />
                    <YAxis allowDecimals={false} stroke="hsl(var(--muted-foreground))" style={{ fontSize: "12px" }} />
                    <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "hsl(var(--muted) / 0.3)" }} />
                    <Legend />
                    {OUTCOME_BARS.map((b) => (
                      <Bar key={b.key} dataKey={b.key} name={b.name} stackId="day" fill={b.color} />
                    ))}
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            <Card className="glassmorphism border-primary/20">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Clock className="h-5 w-5" />
                  Scans in the last 24 hours
                </CardTitle>
                <CardDescription>Scans started each hour, up to now</CardDescription>
              </CardHeader>
              <CardContent>
                <ResponsiveContainer width="100%" height={300}>
                  <BarChart data={hourly}>
                    <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" vertical={false} />
                    <XAxis
                      dataKey="label"
                      stroke="hsl(var(--muted-foreground))"
                      style={{ fontSize: "11px" }}
                      interval={2}
                    />
                    <YAxis allowDecimals={false} stroke="hsl(var(--muted-foreground))" style={{ fontSize: "12px" }} />
                    <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "hsl(var(--muted) / 0.3)" }} />
                    <Bar dataKey="scans" name="Scans" fill="hsl(var(--primary))" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          </div>
        </>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <Card className="glassmorphism border-primary/20">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5" />
              Engine performance
            </CardTitle>
            <CardDescription>
              From the benchmark run on {runDate(benchmark.ranAt)}: how much known malware each engine caught, and
              how many clean files it wrongly flagged. Each engine is scored on the kinds of file it's built for.
              No single engine is meant to catch everything: they vote together.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <ul className="space-y-3" data-testid="analytics-engine-performance">
              {engineRows.map((row) => (
                <li key={row.name} className="space-y-1">
                  <div className="flex items-baseline justify-between gap-3 text-sm">
                    <span>
                      <span className="font-medium">{row.name}</span>
                      {row.scope && <span className="block text-xs text-muted-foreground">{row.scope}</span>}
                    </span>
                    <span className="font-mono text-xs text-muted-foreground">
                      {row.caught}/{row.samples} caught · {row.falseAlarms}/{row.cleanFiles} false alarms
                    </span>
                  </div>
                  <div
                    className="h-2 w-full overflow-hidden rounded-full bg-muted"
                    role="img"
                    aria-label={`${row.caughtPct.toFixed(1)}% of malware caught`}
                  >
                    <div className="h-full bg-primary" style={{ width: `${row.caughtPct}%` }} />
                  </div>
                </li>
              ))}
            </ul>
            <Link
              href="/benchmark"
              className="inline-block text-sm underline decoration-foreground/40 underline-offset-4 hover:decoration-foreground"
            >
              The full benchmark
            </Link>
          </CardContent>
        </Card>

        <Card className="glassmorphism border-primary/20">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Target className="h-5 w-5" />
              Engine Status
            </CardTitle>
            <CardDescription>Live from the analysis engine. Only engines marked Votes count.</CardDescription>
          </CardHeader>
          <CardContent>
            {engines.length === 0 ? (
              <p className="flex h-[300px] items-center justify-center text-center text-sm text-muted-foreground">
                Engine status is unavailable right now.
              </p>
            ) : (
              <ul className="divide-y divide-border border-y border-border">
                {engines.map((engine) => {
                  const state = engineState(engine);
                  return (
                    <li key={engine.id} className="flex items-start justify-between gap-4 py-2.5">
                      <div className="min-w-0">
                        <p className="text-sm font-medium">{engine.name}</p>
                        {engine.description && (
                          <p className="truncate text-xs text-muted-foreground">{engine.description}</p>
                        )}
                      </div>
                      <Badge
                        variant={state === "voting" ? "default" : "outline"}
                        className="shrink-0 font-mono text-[10px] uppercase"
                      >
                        {ENGINE_STATE_LABEL[state]}
                      </Badge>
                    </li>
                  );
                })}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      {data && (
        <Card className="glassmorphism border-primary/20">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <FileStack className="h-5 w-5" />
              What was scanned
            </CardTitle>
            <CardDescription>Files, URLs and emails, all time</CardDescription>
          </CardHeader>
          <CardContent>
            {kinds.length === 0 ? (
              <p className="py-10 text-center text-sm text-muted-foreground">No scans yet.</p>
            ) : (
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={kinds}>
                  <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" vertical={false} />
                  <XAxis dataKey="label" stroke="hsl(var(--muted-foreground))" style={{ fontSize: "12px" }} />
                  <YAxis allowDecimals={false} stroke="hsl(var(--muted-foreground))" style={{ fontSize: "12px" }} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "hsl(var(--muted) / 0.3)" }} />
                  <Bar dataKey="count" name="Scans" fill="hsl(var(--primary))" radius={[6, 6, 0, 0]} maxBarSize={80} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
