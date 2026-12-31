import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Download, FileText, Printer, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { EmptyState } from "@/components/empty-state";
import { openTeams, type TeamSummary } from "@/lib/teams";
import { STATUS_LABELS, severityClass } from "@/lib/findings";
import { cn } from "@/lib/utils";
import {
  DEFAULT_PERIOD,
  DOWNLOADS,
  PERIODS,
  PERIOD_LABELS,
  type Report,
  type ReportDomain,
  domainsUrl,
  gapWarning,
  reportUrl,
  severityBreakdown,
  shortDate,
  trend,
} from "@/lib/reports";

function Stat({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <div className="rounded-lg border border-border/60 p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="mt-1 text-xl font-semibold tabular-nums">{value}</p>
      {hint && <p className="mt-0.5 text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

function Trend({ report }: { report: Report }) {
  const bars = trend(report.runs);
  if (bars.length < 2) return null;
  return (
    <div>
      <p className="mb-2 text-xs font-medium text-muted-foreground">Issues seen per scan</p>
      <div className="flex h-20 items-end gap-1" role="img" aria-label="Issues seen per scan, oldest first" data-testid="report-trend">
        {bars.map((b) => (
          <div
            key={b.id}
            title={`${shortDate(b.at)}: ${b.detected} issue${b.detected === 1 ? "" : "s"}${b.incomplete ? " (scan incomplete)" : ""}`}
            className={cn("min-w-[4px] flex-1 rounded-t", b.incomplete ? "bg-amber-500/60" : "bg-primary/70")}
            style={{ height: `${Math.max(b.height, 4)}%` }}
          />
        ))}
      </div>
    </div>
  );
}

export function ReportView({ report, scope }: { report: Report; scope: string }) {
  const s = report.summary;
  const gap = gapWarning(s);
  const days = report.periodDays;
  return (
    <div className="space-y-5" data-testid="report-view">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 text-base font-medium">
            {report.domain}
            {report.verified && (
              <Badge variant="outline" className="gap-1 text-xs font-normal">
                <ShieldCheck className="h-3 w-3" /> Verified
              </Badge>
            )}
          </h3>
          <p className="text-xs text-muted-foreground">
            {report.owner} · since {shortDate(report.periodStart)}
          </p>
        </div>
        <div className="flex flex-wrap gap-2" data-testid="report-downloads">
          {DOWNLOADS.map((d) => (
            <Button key={d.format} asChild size="sm" variant={d.format === "html" ? "default" : "outline"} className="h-8">
              <a
                href={reportUrl(report.domain, scope, days, d.format)}
                title={d.hint}
                {...(d.format === "html" ? { target: "_blank", rel: "noopener noreferrer" } : { download: "" })}
              >
                {d.format === "html" ? <Printer className="mr-1 h-3.5 w-3.5" /> : <Download className="mr-1 h-3.5 w-3.5" />}
                {d.label}
              </a>
            </Button>
          ))}
        </div>
      </div>

      <p className="rounded-md bg-muted/50 px-3 py-2 text-sm font-medium" data-testid="report-headline">
        {s.headline}
      </p>
      {gap && (
        <p className="flex items-start gap-2 text-sm text-amber-700 dark:text-amber-400" data-testid="report-gap">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" /> {gap}
        </p>
      )}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Unresolved" value={s.unresolvedTotal} hint={severityBreakdown(s)} />
        <Stat label="Found in period" value={s.foundInPeriod} />
        <Stat label="Verified fixed" value={s.resolvedInPeriod} hint={s.reopenedInPeriod ? `${s.reopenedInPeriod} reopened` : undefined} />
        <Stat
          label="Median days to fix"
          value={s.medianDaysToResolve ?? "—"}
          hint={s.oldestUnresolvedSince ? `Oldest open since ${shortDate(s.oldestUnresolvedSince)}` : undefined}
        />
      </div>

      <Trend report={report} />

      <div>
        <p className="mb-2 text-xs font-medium text-muted-foreground">
          Issues ({report.findings.length}) · {s.scansInPeriod} scan{s.scansInPeriod === 1 ? "" : "s"} in this period
        </p>
        {report.findings.length === 0 ? (
          <p className="text-sm text-muted-foreground">Verdyx hasn&apos;t recorded any issues on this domain.</p>
        ) : (
          <ul className="divide-y divide-border/60 rounded-lg border border-border/60" data-testid="report-findings">
            {report.findings.map((f) => (
              <li key={f.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
                <Badge variant="outline" className={cn("text-[11px] uppercase", severityClass(f.severity))}>
                  {f.severity}
                </Badge>
                <span className="min-w-0 flex-1 truncate">{f.title}</span>
                <span className="text-xs text-muted-foreground">{STATUS_LABELS[f.status] ?? f.status}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
      <p className="text-xs text-muted-foreground">{report.coverage}</p>
    </div>
  );
}

/** One domain's security report: summary, change over time, and downloads. */
export function ReportsPanel() {
  const [scope, setScope] = useState("personal");
  const [picked, setPicked] = useState<string | null>(null);
  const [days, setDays] = useState<number>(DEFAULT_PERIOD);
  const { data: teams = [] } = useQuery<TeamSummary[]>({ queryKey: ["/api/orgs"], select: openTeams });
  const { data, isLoading, isError, refetch } = useQuery<{ domains: ReportDomain[] }>({ queryKey: [domainsUrl(scope)] });
  const domains = data?.domains ?? [];
  const domain = picked && domains.some((d) => d.domain === picked) ? picked : domains[0]?.domain ?? null;
  const report = useQuery<Report>({
    queryKey: [domain ? reportUrl(domain, scope, days) : "none"],
    enabled: domain !== null,
  });

  return (
    <Card className="space-y-5 p-5 sm:p-6" data-testid="reports-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-medium tracking-tight">
            <FileText className="h-5 w-5 text-primary" /> Reports
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            One domain&apos;s issues, how they changed across scans, and what was verified fixed. Download it, or open a
            printable page to share or save as PDF.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Select
            value={scope}
            onValueChange={(v) => {
              setScope(v);
              setPicked(null);
            }}
          >
            <SelectTrigger className="h-9 w-[180px]" aria-label="Whose reports">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="personal">My domains</SelectItem>
              {teams.map((t) => (
                <SelectItem key={t.id} value={t.id}>
                  Team: {t.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={String(days)} onValueChange={(v) => setDays(Number(v))}>
            <SelectTrigger className="h-9 w-[150px]" aria-label="Report period">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PERIODS.map((p) => (
                <SelectItem key={p} value={String(p)}>
                  {PERIOD_LABELS[p]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {isError ? (
        <p className="text-sm text-destructive">
          Couldn&apos;t load your domains.{" "}
          <button type="button" className="underline" onClick={() => refetch()}>
            Retry
          </button>
        </p>
      ) : isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : domains.length === 0 ? (
        <EmptyState
          icon={FileText}
          title="Nothing to report yet"
          description="Scan a domain in Findings. Each domain you scan gets a report here."
        />
      ) : (
        <div className="grid gap-5 lg:grid-cols-[220px_1fr]">
          <ul className="space-y-1" data-testid="report-domains" aria-label="Domains">
            {domains.map((d) => (
              <li key={d.domain}>
                <button
                  type="button"
                  onClick={() => setPicked(d.domain)}
                  aria-current={d.domain === domain ? "true" : undefined}
                  className={cn(
                    "flex w-full items-center justify-between gap-2 rounded-md px-3 py-2 text-left text-sm hover:bg-muted/60",
                    d.domain === domain && "bg-muted",
                  )}
                >
                  <span className="min-w-0 truncate">{d.domain}</span>
                  {d.unresolved > 0 && (
                    <Badge variant="outline" className="shrink-0 text-xs tabular-nums" title="Unresolved issues">
                      {d.unresolved}
                    </Badge>
                  )}
                </button>
              </li>
            ))}
          </ul>
          <div className="min-w-0">
            {report.isError ? (
              <p className="text-sm text-destructive">
                Couldn&apos;t load this report.{" "}
                <button type="button" className="underline" onClick={() => report.refetch()}>
                  Retry
                </button>
              </p>
            ) : report.data ? (
              <ReportView report={report.data} scope={scope} />
            ) : (
              <p className="text-sm text-muted-foreground">Loading…</p>
            )}
          </div>
        </div>
      )}
    </Card>
  );
}
