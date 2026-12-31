import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, CheckCircle2, ListChecks, Loader2, RotateCcw, ScanSearch, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { EmptyState } from "@/components/empty-state";
import { ScanHistory } from "@/components/scan-history";
import { changeSummary, scansUrl } from "@/lib/scan-history";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { openTeams, serverMessage, type TeamSummary } from "@/lib/teams";
import { timeAgo } from "@/lib/live-hunts";
import { cn } from "@/lib/utils";
import {
  FINDINGS,
  STATUS_GROUPS,
  STATUS_LABELS,
  actionsFor,
  canRetest,
  checkLabel,
  eventLabel,
  groupCount,
  scanSummary,
  severityClass,
  unconfirmedLabel,
  type Action,
  type Finding,
  type FindingDetail,
  type FindingList,
  type ScanResult,
} from "@/lib/findings";

function listUrl(scope: string): string {
  return scope === "personal" ? FINDINGS : `${FINDINGS}?teamId=${encodeURIComponent(scope)}`;
}

function Evidence({ value }: { value: Record<string, unknown> | null }) {
  if (!value || Object.keys(value).length === 0) return null;
  return (
    <pre className="max-h-48 overflow-auto rounded bg-muted/30 p-2 font-mono text-[11px] leading-relaxed">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

function FindingDetailView({ id, onChanged }: { id: string; onChanged: () => void }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const key = [`${FINDINGS}/${id}`];
  const { data } = useQuery<FindingDetail>({ queryKey: key });
  const [pending, setPending] = useState<Action | null>(null);
  const [note, setNote] = useState("");

  const done = (fresh: FindingDetail) => {
    queryClient.setQueryData(key, fresh);
    onChanged();
  };
  const failed = (title: string) => (err: unknown) =>
    toast({ title, description: serverMessage(err, "Please try again."), variant: "destructive" });

  const change = useMutation({
    mutationFn: async ({ to, note }: { to: string; note?: string }) =>
      (await apiRequest("PATCH", `${FINDINGS}/${id}`, { status: to, note })).json(),
    onSuccess: (fresh: FindingDetail) => {
      setPending(null);
      setNote("");
      done(fresh);
    },
    onError: failed("Couldn't change the finding"),
  });
  const retest = useMutation({
    mutationFn: async () => (await apiRequest("POST", `${FINDINGS}/${id}/retest`)).json(),
    onSuccess: (fresh: FindingDetail & { retest: { result: string } }) => {
      done(fresh);
      const r = fresh.retest.result;
      toast({
        title: r === "absent" ? "Gone" : r === "present" ? "Still there" : "Couldn't check",
        description:
          r === "absent"
            ? "Verdyx checked again and the issue is gone."
            : r === "present"
              ? "Verdyx still sees the issue."
              : "The check couldn't run, so nothing changed. Try again in a minute.",
      });
    },
    onError: failed("Couldn't retest"),
  });

  if (!data) return <p className="text-xs text-muted-foreground">Loading…</p>;
  const actions = actionsFor(data.status, data.yourRole);

  return (
    <div className="space-y-4 pt-3" data-testid="finding-detail">
      <div className="space-y-1">
        <p className="text-xs font-medium">What Verdyx saw</p>
        <Evidence value={data.evidence} />
      </div>

      {(actions.length > 0 || canRetest(data.yourRole)) && (
        <div className="space-y-2">
          <div className="flex flex-wrap gap-2">
            {canRetest(data.yourRole) && (
              <Button
                size="sm"
                variant={data.status === "fixed" ? "default" : "outline"}
                className="h-8"
                onClick={() => retest.mutate()}
                disabled={retest.isPending}
                data-testid="button-retest"
              >
                {retest.isPending ? (
                  <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />
                ) : (
                  <RotateCcw className="mr-1 h-3.5 w-3.5" />
                )}
                Retest now
              </Button>
            )}
            {actions.map((a) => (
              <Button
                key={a.to}
                size="sm"
                variant="outline"
                className="h-8"
                disabled={change.isPending}
                onClick={() => (a.needsNote ? setPending(a) : change.mutate({ to: a.to }))}
                data-testid={`button-status-${a.to}`}
              >
                {a.label}
              </Button>
            ))}
          </div>
          {data.status === "fixed" && (
            <p className="text-xs text-muted-foreground">
              Marked fixed, but not verified. Retest it: only a retest that no longer sees the issue resolves it.
            </p>
          )}
          {pending && (
            <div className="space-y-2 rounded border border-border/60 p-2">
              <Textarea
                value={note}
                onChange={(e) => setNote(e.target.value)}
                maxLength={2000}
                placeholder={
                  pending.to === "false_positive"
                    ? "Why is the detection wrong? e.g. the CNAME points at a service we still own"
                    : "Why is this risk accepted, and until when?"
                }
                aria-label="Reason"
                className="min-h-[70px] text-sm"
              />
              <div className="flex gap-2">
                <Button
                  size="sm"
                  className="h-8"
                  disabled={!note.trim() || change.isPending}
                  onClick={() => change.mutate({ to: pending.to, note: note.trim() })}
                >
                  {pending.label}
                </Button>
                <Button size="sm" variant="ghost" className="h-8" onClick={() => setPending(null)}>
                  Cancel
                </Button>
              </div>
            </div>
          )}
        </div>
      )}

      <div className="space-y-1">
        <p className="text-xs font-medium">History</p>
        <ol className="space-y-1.5" data-testid="finding-history">
          {data.history.map((e, i) => (
            <li key={i} className="text-xs">
              <span className="text-muted-foreground">{timeAgo(e.at)} · </span>
              {eventLabel(e)}
              {e.kind === "status" && e.note && (
                <span className="block pl-3 text-muted-foreground">&ldquo;{e.note}&rdquo;</span>
              )}
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

function FindingRow({ f, open, onToggle, onChanged }: { f: Finding; open: boolean; onToggle: () => void; onChanged: () => void }) {
  const check = checkLabel(f.lastCheckResult);
  return (
    <li className="rounded-md border border-border/60 p-3" data-testid="finding-row">
      <button type="button" className="flex w-full flex-col gap-1.5 text-left" onClick={onToggle} aria-expanded={open}>
        <span className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={cn("uppercase tracking-wide text-[10px]", severityClass(f.severity))}>
            {f.severity}
          </Badge>
          <span className="text-sm font-medium">{f.title}</span>
          {unconfirmedLabel(f) && (
            <Badge
              variant="outline"
              className="border-amber-500/40 text-[10px] text-amber-600 dark:text-amber-400"
              title="Matched on the version only. Verdyx didn't test it, and fixes are often backported without changing the version."
            >
              {unconfirmedLabel(f)}
            </Badge>
          )}
          {f.verified && (
            <Badge
              variant="outline"
              className="border-emerald-500/40 text-[10px] text-emerald-600 dark:text-emerald-400"
              title={`${f.rootDomain} is a verified asset`}
            >
              <BadgeCheck className="mr-1 h-3 w-3" />
              Your domain
            </Badge>
          )}
        </span>
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
          <span className="truncate font-mono">{f.asset}</span>
          <Badge variant="secondary" className="text-[10px]">
            {STATUS_LABELS[f.status]}
          </Badge>
          <span>last seen {timeAgo(f.lastSeen)}</span>
          {check && f.lastCheckedAt && (
            <span>
              retest: {check}, {timeAgo(f.lastCheckedAt)}
            </span>
          )}
          {f.teamName && <span>· {f.teamName}</span>}
        </span>
      </button>
      {open && <FindingDetailView id={f.id} onChanged={onChanged} />}
    </li>
  );
}

/**
 * Findings: the issues recon found (takeover risks and exposed keys), kept
 * until a retest shows they're gone.
 */
export function FindingsPanel() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [url, setUrl] = useState("");
  const [scope, setScope] = useState("personal");
  const [group, setGroup] = useState("open");
  const [open, setOpen] = useState<string | null>(null);
  const { data: teams = [] } = useQuery<TeamSummary[]>({ queryKey: ["/api/orgs"], select: openTeams });
  const listKey = [listUrl(scope)];
  const { data, isLoading, isError, refetch } = useQuery<FindingList>({ queryKey: listKey });
  const refresh = () => queryClient.invalidateQueries({ queryKey: listKey });

  const scan = useMutation({
    mutationFn: async () =>
      (await apiRequest("POST", `${FINDINGS}/scan`, { url: url.trim(), teamId: scope === "personal" ? null : scope })).json(),
    onSuccess: (r: ScanResult) => {
      refresh();
      queryClient.invalidateQueries({ queryKey: [scansUrl(scope)] });
      setGroup("open");
      toast({
        title: r.detected ? "Scan finished" : "Nothing found",
        description: r.changes ? `${scanSummary(r)} ${changeSummary(r.changes)}` : scanSummary(r),
        variant: r.incomplete.length && !r.detected ? "destructive" : undefined,
      });
    },
    onError: (err) =>
      toast({ title: "Couldn't scan", description: serverMessage(err, "Please try again."), variant: "destructive" }),
  });

  const counts = data?.counts ?? {};
  const statuses = STATUS_GROUPS.find((g) => g.key === group)?.statuses ?? [];
  const shown = (data?.findings ?? []).filter((f) => statuses.includes(f.status));
  const total = Object.values(counts).reduce((n, c) => n + (c ?? 0), 0);

  return (
    <Card className="space-y-5 p-5 sm:p-6" data-testid="findings-panel">
      <div>
        <h2 className="flex items-center gap-2 text-lg font-medium tracking-tight">
          <ListChecks className="h-5 w-5 text-primary" /> Findings
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">
          Scan a site for subdomain takeover risks, keys exposed in its JavaScript, SPF or DMARC gaps that let
          others send email as it, problems with the TLS certificate it serves, and software versions with
          published vulnerabilities (possible matches, never confirmed). On domains you&apos;ve verified in Assets,
          Verdyx also checks whether a .git folder
          or .env file can be downloaded. Each issue is kept here with its evidence until a retest shows it&apos;s
          gone. Only scan sites you&apos;re allowed to test.
        </p>
      </div>

      <form
        className="flex flex-col gap-2 sm:flex-row"
        onSubmit={(e) => {
          e.preventDefault();
          if (url.trim()) scan.mutate();
        }}
      >
        <Input
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://example.com"
          className="h-9"
          aria-label="Site to scan"
          data-testid="input-findings-url"
        />
        <Select value={scope} onValueChange={setScope}>
          <SelectTrigger className="h-9 sm:w-[180px]" aria-label="Whose findings">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="personal">My findings</SelectItem>
            {teams.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                Team: {t.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button type="submit" size="sm" className="h-9 shrink-0" disabled={!url.trim() || scan.isPending} data-testid="button-findings-scan">
          {scan.isPending ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <ScanSearch className="mr-1 h-3.5 w-3.5" />}
          {scan.isPending ? "Scanning…" : "Scan for issues"}
        </Button>
      </form>

      <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Filter findings">
        {STATUS_GROUPS.map((g) => (
          <Button
            key={g.key}
            size="sm"
            variant={group === g.key ? "secondary" : "ghost"}
            className="h-7 text-xs"
            role="tab"
            aria-selected={group === g.key}
            onClick={() => setGroup(g.key)}
            data-testid={`findings-filter-${g.key}`}
          >
            {g.label} <span className="ml-1 tabular-nums text-muted-foreground">{groupCount(counts, g.statuses)}</span>
          </Button>
        ))}
      </div>

      {isError ? (
        <p className="text-sm text-destructive">
          Couldn&apos;t load findings.{" "}
          <button type="button" className="underline" onClick={() => refetch()}>
            Retry
          </button>
        </p>
      ) : isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : shown.length === 0 ? (
        <EmptyState
          icon={total === 0 ? ShieldAlert : CheckCircle2}
          title={total === 0 ? "No findings yet" : "Nothing here"}
          description={
            total === 0
              ? "Scan a site you're allowed to test. Takeover risks and exposed keys show up here."
              : "No findings in this group."
          }
        />
      ) : (
        <ul className="space-y-2" data-testid="findings-list">
          {shown.map((f) => (
            <FindingRow
              key={f.id}
              f={f}
              open={open === f.id}
              onToggle={() => setOpen(open === f.id ? null : f.id)}
              onChanged={refresh}
            />
          ))}
        </ul>
      )}

      <ScanHistory scope={scope} />
    </Card>
  );
}
