import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { History } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { timeAgo } from "@/lib/live-hunts";
import { STATUS_LABELS, type FindingStatus } from "@/lib/findings";
import {
  SCANS,
  changeSummary,
  describeFingerprint,
  formatDuration,
  scansUrl,
  type ScanRun,
  type ScanRunDetail,
  type ScanRunList,
} from "@/lib/scan-history";

function NameList({ title, names }: { title: string; names: string[] }) {
  if (names.length === 0) return null;
  return (
    <div>
      <p className="text-xs font-medium">{title}</p>
      <ul className="mt-0.5 space-y-0.5">
        {names.slice(0, 50).map((n) => (
          <li key={n} className="break-all font-mono text-[11px] text-muted-foreground">
            {n}
          </li>
        ))}
        {names.length > 50 && <li className="text-[11px] text-muted-foreground">and {names.length - 50} more</li>}
      </ul>
    </div>
  );
}

function RunDetail({ id }: { id: string }) {
  const { data, isError } = useQuery<ScanRunDetail>({ queryKey: [`${SCANS}/${id}`] });
  if (isError) return <p className="pt-2 text-xs text-destructive">Couldn&apos;t load this scan.</p>;
  if (!data) return <p className="pt-2 text-xs text-muted-foreground">Loading…</p>;
  const c = data.changes;
  return (
    <div className="space-y-3 pt-3" data-testid="scan-detail">
      <p className="text-xs">{changeSummary(c)}</p>
      {c && (
        <div className="grid gap-3 sm:grid-cols-2">
          <NameList title="New live subdomains" names={c.newSubdomains} />
          <NameList title="No longer live" names={c.goneSubdomains} />
          <NameList title="New issues" names={c.newFindings.map(describeFingerprint)} />
          <NameList title="Not seen this time (not the same as fixed)" names={c.notSeenFindings.map(describeFingerprint)} />
        </div>
      )}
      {data.findings.length > 0 && (
        <div>
          <p className="text-xs font-medium">Issues this scan saw, and where they stand now</p>
          <ul className="mt-1 space-y-1">
            {data.findings.map((f) => (
              <li key={f.id} className="flex flex-wrap items-center gap-2 text-xs">
                <span className="uppercase text-[10px] text-muted-foreground">{f.severity}</span>
                <span>{f.title}</span>
                <Badge variant="secondary" className="text-[10px]">
                  {STATUS_LABELS[f.status as FindingStatus] ?? f.status}
                </Badge>
                {f.firstFoundHere && <span className="text-muted-foreground">first found here</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="text-[11px] text-muted-foreground">
        {data.targetUrl} · {data.scannerVersion} · {formatDuration(data.durationMs)}
      </p>
    </div>
  );
}

function RunRow({ run, open, onToggle }: { run: ScanRun; open: boolean; onToggle: () => void }) {
  return (
    <li className="rounded-md border border-border/60 p-3" data-testid="scan-row">
      <button type="button" className="flex w-full flex-col gap-1 text-left" onClick={onToggle} aria-expanded={open}>
        <span className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-sm">{run.rootDomain}</span>
          {run.status === "complete" ? (
            <Badge variant="outline" className="text-[10px]">
              Complete
            </Badge>
          ) : (
            <Badge variant="outline" className="border-amber-500/40 text-[10px] text-amber-600 dark:text-amber-400">
              Incomplete: {run.incomplete.join(", ")}
            </Badge>
          )}
          <span className="text-xs text-muted-foreground">{timeAgo(run.startedAt)}</span>
        </span>
        <span className="text-xs text-muted-foreground">
          {run.detected} {run.detected === 1 ? "issue" : "issues"} ({run.new} new
          {run.reopened ? `, ${run.reopened} reopened` : ""}) · {run.subdomainsLive} live of {run.subdomainsTotal}{" "}
          subdomains{run.subdomainsTruncated ? " (list cut short)" : ""}
          {run.teamName ? ` · ${run.teamName}` : ""}
        </span>
      </button>
      {open && <RunDetail id={run.id} />}
    </li>
  );
}

/** Past findings scans, newest first, each compared with the one before. */
export function ScanHistory({ scope }: { scope: string }) {
  const [open, setOpen] = useState<string | null>(null);
  const { data, isLoading, isError } = useQuery<ScanRunList>({ queryKey: [scansUrl(scope)] });
  const scans = data?.scans ?? [];
  return (
    <section className="space-y-2" data-testid="scan-history">
      <h3 className="flex items-center gap-2 text-sm font-medium">
        <History className="h-4 w-4 text-primary" /> Scan history
      </h3>
      {isError ? (
        <p className="text-xs text-destructive">Couldn&apos;t load scan history.</p>
      ) : isLoading ? (
        <p className="text-xs text-muted-foreground">Loading…</p>
      ) : scans.length === 0 ? (
        <p className="text-xs text-muted-foreground">No scans yet. Each scan is kept here and compared with the one before.</p>
      ) : (
        <ul className="space-y-2">
          {scans.map((r) => (
            <RunRow key={r.id} run={r} open={open === r.id} onToggle={() => setOpen(open === r.id ? null : r.id)} />
          ))}
        </ul>
      )}
    </section>
  );
}
