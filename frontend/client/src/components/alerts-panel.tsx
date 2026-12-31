import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, CheckCheck, Loader2, Mail } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { EmptyState } from "@/components/empty-state";
import { GithubIssuesCard } from "@/components/github-issues-card";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { openTeams, serverMessage, type TeamSummary } from "@/lib/teams";
import { timeAgo } from "@/lib/live-hunts";
import { cn } from "@/lib/utils";
import {
  ALERTS,
  ALERT_EMAIL,
  EMAIL_MODE_LABELS,
  MIN_SEVERITY_LABELS,
  SEVERITIES,
  alertHeadline,
  alertsUrl,
  browserTimeZone,
  emailBlocker,
  emailSummary,
  hourLabel,
  itemName,
  rulesSummary,
  rulesUrl,
  severityClass,
  THIRD_PARTY_USE,
  type Alert,
  type AlertList,
  type AlertRules,
  type EmailMode,
  type EmailResponse,
  type EmailSettings,
  type RulesResponse,
  type Severity,
} from "@/lib/alerts";

function AlertRow({ a, onRead }: { a: Alert; onRead: (id: string) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <li
      className={cn("rounded-md border p-3", a.read ? "border-border/60" : "border-primary/40 bg-primary/[0.03]")}
      data-testid="alert-row"
    >
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          className="flex min-w-0 flex-1 flex-col gap-0.5 text-left"
          onClick={() => {
            setOpen(!open);
            if (!a.read) onRead(a.id);
          }}
          aria-expanded={open}
        >
          <span className="flex flex-wrap items-center gap-2">
            {!a.read && <span className="h-2 w-2 rounded-full bg-primary" aria-label="Unread" />}
            <span className="font-mono text-sm">{a.domain}</span>
            {a.topSeverity && (
              <Badge variant="outline" className={cn("text-[10px] uppercase", severityClass(a.topSeverity))}>
                {a.topSeverity}
              </Badge>
            )}
            <span className="text-xs text-muted-foreground">{timeAgo(a.createdAt)}</span>
          </span>
          <span className="text-xs text-muted-foreground">
            {alertHeadline(a)}
            {a.teamName ? ` · ${a.teamName}` : ""}
          </span>
        </button>
      </div>
      {open && (
        <div className="mt-3 space-y-3 border-t border-border/50 pt-3" data-testid="alert-detail">
          {a.findings.length > 0 && (
            <ul className="space-y-1">
              {a.findings.map((f) => (
                <li key={f.id} className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant="outline" className={cn("text-[10px] uppercase", severityClass(f.severity))}>
                    {f.severity}
                  </Badge>
                  <span>{itemName(f)}</span>
                  {f.reason === "reopened" && <span className="text-muted-foreground">reopened: it was fixed, and is back</span>}
                </li>
              ))}
            </ul>
          )}
          {a.newSubdomains.length > 0 && (
            <div>
              <p className="text-xs font-medium">New live subdomains</p>
              <ul className="mt-0.5 space-y-0.5">
                {a.newSubdomains.slice(0, 50).map((s) => (
                  <li key={s} className="break-all font-mono text-[11px] text-muted-foreground">
                    {s}
                  </li>
                ))}
                {a.newSubdomains.length > 50 && (
                  <li className="text-[11px] text-muted-foreground">and {a.newSubdomains.length - 50} more</li>
                )}
              </ul>
            </div>
          )}
          {(a.newThirdParties?.length ?? 0) > 0 && (
            <div data-testid="alert-third-parties">
              <p className="text-xs font-medium">New third parties</p>
              <ul className="mt-0.5 space-y-0.5">
                {a.newThirdParties!.map((t) => (
                  <li key={`${t.kind}:${t.name}`} className="text-[11px] text-muted-foreground">
                    <span className="font-medium text-foreground">{t.label}</span> for {THIRD_PARTY_USE[t.type] ?? "use"}, by{" "}
                    <span className="font-mono">{t.via}</span>
                  </li>
                ))}
              </ul>
              <p className="mt-0.5 text-[11px] text-muted-foreground">
                Something this domain never used before. If you didn&apos;t add it, find out who did.
              </p>
            </div>
          )}
          {a.notCompared.length > 0 && (
            <p className="text-xs text-amber-600 dark:text-amber-400">
              Not compared: {a.notCompared.join(", ")}, because a check didn&apos;t finish. There may be more than this.
            </p>
          )}
          <p className="text-[11px] text-muted-foreground">
            Open the Findings tab to triage these issues; the scan is in its Scan history.
          </p>
        </div>
      )}
    </li>
  );
}

function RulesCard({ scope }: { scope: string }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const key = [rulesUrl(scope)];
  const { data } = useQuery<RulesResponse>({ queryKey: key });
  // Unsaved edits; until there are some, the form shows the saved rules.
  const [edits, setDraft] = useState<AlertRules | null>(null);

  const save = useMutation({
    mutationFn: async (rules: AlertRules) =>
      (await apiRequest("PUT", "/api/alerts/rules", { ...rules, teamId: scope === "personal" ? null : scope })).json(),
    onSuccess: (r: RulesResponse) => {
      queryClient.setQueryData(key, r);
      setDraft(null);
      toast({ title: "Alert rules saved", description: rulesSummary(r.rules) });
    },
    onError: (err) =>
      toast({ title: "Couldn't save", description: serverMessage(err, "Please try again."), variant: "destructive" }),
  });

  if (!data) return null;
  const draft = edits ?? data.rules;
  const edit = data.canEdit;
  const changed = JSON.stringify(draft) !== JSON.stringify(data.rules);
  const toggle = (k: "newIssues" | "reopened" | "newSubdomains" | "newThirdParties", label: string) => (
    <div className="flex items-center gap-2">
      <Checkbox
        id={`rule-${k}`}
        checked={draft[k]}
        disabled={!edit}
        onCheckedChange={(v) => setDraft({ ...draft, [k]: v === true })}
      />
      <Label htmlFor={`rule-${k}`} className="text-xs font-normal">
        {label}
      </Label>
    </div>
  );

  return (
    <div className="space-y-3 rounded-md border border-border/60 p-3" data-testid="alert-rules">
      <div>
        <p className="text-sm font-medium">Rules</p>
        <p className="text-xs text-muted-foreground">
          What counts as an alert, here and in <span className="font-mono">monitor.changed</span> webhooks.{" "}
          {rulesSummary(data.rules)}
        </p>
      </div>
      <div className="flex flex-wrap gap-x-5 gap-y-2">
        {toggle("newIssues", "New issues")}
        {toggle("reopened", "Reopened issues")}
        {toggle("newSubdomains", "New live subdomains")}
        {toggle("newThirdParties", "New third parties")}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs">Issue severity</span>
        <Select
          value={draft.minSeverity}
          onValueChange={(v) => setDraft({ ...draft, minSeverity: v as Severity })}
          disabled={!edit}
        >
          <SelectTrigger className="h-8 w-[180px] text-xs" aria-label="Minimum issue severity">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {SEVERITIES.map((s) => (
              <SelectItem key={s} value={s}>
                {MIN_SEVERITY_LABELS[s]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {edit && (
          <Button size="sm" className="h-8" disabled={!changed || save.isPending} onClick={() => save.mutate(draft)}>
            {save.isPending && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}
            Save rules
          </Button>
        )}
      </div>
      {!edit && <p className="text-[11px] text-muted-foreground">Only team owners and admins can change the rules.</p>}
    </div>
  );
}

const HOURS = Array.from({ length: 24 }, (_, h) => h);

function HourSelect({
  value,
  onChange,
  label,
  disabled,
}: {
  value: number;
  onChange: (h: number) => void;
  label: string;
  disabled: boolean;
}) {
  return (
    <Select value={String(value)} onValueChange={(v) => onChange(Number(v))} disabled={disabled}>
      <SelectTrigger className="h-8 w-[92px] text-xs" aria-label={label}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {HOURS.map((h) => (
          <SelectItem key={h} value={String(h)}>
            {hourLabel(h)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

/** The caller's own alert email settings; they cover personal and team alerts. */
function EmailCard() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { data } = useQuery<EmailResponse>({ queryKey: [ALERT_EMAIL] });
  const [edits, setDraft] = useState<EmailSettings | null>(null);

  const save = useMutation({
    mutationFn: async (s: EmailSettings) =>
      (await apiRequest("PUT", ALERT_EMAIL, { ...s, timezone: browserTimeZone() })).json(),
    onSuccess: (r: EmailResponse) => {
      queryClient.setQueryData([ALERT_EMAIL], r);
      setDraft(null);
      toast({ title: "Email settings saved", description: emailSummary(r.settings) });
    },
    onError: (err) =>
      toast({ title: "Couldn't save", description: serverMessage(err, "Please try again."), variant: "destructive" }),
  });

  if (!data) return null;
  const draft = edits ?? data.settings;
  const changed = JSON.stringify(draft) !== JSON.stringify(data.settings) || data.settings.timezone !== browserTimeZone();
  const blocker = emailBlocker(data);
  const quiet = draft.quietStart !== null && draft.quietEnd !== null;
  const busy = save.isPending;

  return (
    <div className="space-y-3 rounded-md border border-border/60 p-3" data-testid="alert-email">
      <div>
        <p className="flex items-center gap-2 text-sm font-medium">
          <Mail className="h-4 w-4 text-primary" /> Email
        </p>
        <p className="text-xs text-muted-foreground">
          Your own setting, for your alerts and every team you&apos;re in. {emailSummary(data.settings)}
        </p>
      </div>
      {blocker && <p className="text-xs text-amber-600 dark:text-amber-400">{blocker}</p>}
      {data.lastError && !blocker && (
        <p className="text-xs text-amber-600 dark:text-amber-400">The last email couldn&apos;t be sent: {data.lastError}</p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Select value={draft.mode} onValueChange={(v) => setDraft({ ...draft, mode: v as EmailMode })} disabled={busy}>
          <SelectTrigger className="h-8 w-[160px] text-xs" aria-label="When to email">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {(Object.keys(EMAIL_MODE_LABELS) as EmailMode[]).map((m) => (
              <SelectItem key={m} value={m}>
                {EMAIL_MODE_LABELS[m]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {draft.mode === "daily" && (
          <>
            <span className="text-xs">at</span>
            <HourSelect
              value={draft.digestHour}
              onChange={(h) => setDraft({ ...draft, digestHour: h })}
              label="Digest hour"
              disabled={busy}
            />
          </>
        )}
      </div>
      {draft.mode === "instant" && (
        <div className="flex flex-wrap items-center gap-2">
          <Checkbox
            id="quiet-hours"
            checked={quiet}
            disabled={busy}
            onCheckedChange={(v) =>
              setDraft(v === true ? { ...draft, quietStart: 22, quietEnd: 7 } : { ...draft, quietStart: null, quietEnd: null })
            }
          />
          <Label htmlFor="quiet-hours" className="text-xs font-normal">
            Quiet hours
          </Label>
          {quiet && (
            <>
              <HourSelect
                value={draft.quietStart ?? 22}
                onChange={(h) => setDraft({ ...draft, quietStart: h })}
                label="Quiet hours start"
                disabled={busy}
              />
              <span className="text-xs">to</span>
              <HourSelect
                value={draft.quietEnd ?? 7}
                onChange={(h) => setDraft({ ...draft, quietEnd: h })}
                label="Quiet hours end"
                disabled={busy}
              />
            </>
          )}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" className="h-8" disabled={!changed || busy} onClick={() => save.mutate(draft)}>
          {busy && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}
          Save email settings
        </Button>
        <span className="text-[11px] text-muted-foreground">
          Times are in {browserTimeZone()}
          {data.address ? ` · to ${data.address}` : ""}
          {data.lastSentAt ? ` · last sent ${timeAgo(data.lastSentAt)}` : ""}
        </span>
      </div>
    </div>
  );
}

/** Alerts from monitoring, newest first, and the rules for what counts. */
export function AlertsPanel() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [scope, setScope] = useState("personal");
  const { data: teams = [] } = useQuery<TeamSummary[]>({ queryKey: ["/api/orgs"], select: openTeams });
  const listKey = [alertsUrl(scope)];
  const { data, isLoading, isError, refetch } = useQuery<AlertList>({ queryKey: listKey });
  const refresh = () => queryClient.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith(ALERTS) });
  const failed = (err: unknown) =>
    toast({ title: "Couldn't mark read", description: serverMessage(err, "Please try again."), variant: "destructive" });

  const read = useMutation({
    mutationFn: async (id: string) => apiRequest("POST", `${ALERTS}/${id}/read`),
    onSuccess: refresh,
    onError: failed,
  });
  const readAll = useMutation({
    mutationFn: async () => apiRequest("POST", `${ALERTS}/read-all`, { teamId: scope === "personal" ? null : scope }),
    onSuccess: refresh,
    onError: failed,
  });

  const alerts = data?.alerts ?? [];
  return (
    <Card className="space-y-5 p-5 sm:p-6" data-testid="alerts-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-medium tracking-tight">
            <Bell className="h-5 w-5 text-primary" /> Alerts
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            What monitoring found on your verified domains: new issues, issues that came back after a fix, and new live
            subdomains. A team shares one inbox.
          </p>
        </div>
        <Select value={scope} onValueChange={setScope}>
          <SelectTrigger className="h-9 w-[180px]" aria-label="Whose alerts">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="personal">My alerts</SelectItem>
            {teams.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                Team: {t.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      <div className="grid gap-3 lg:grid-cols-2">
        <RulesCard key={scope} scope={scope} />
        <EmailCard />
        <GithubIssuesCard key={`gh-${scope}`} scope={scope} />
      </div>

      {isError ? (
        <p className="text-sm text-destructive">
          Couldn&apos;t load alerts.{" "}
          <button type="button" className="underline" onClick={() => refetch()}>
            Retry
          </button>
        </p>
      ) : isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : alerts.length === 0 ? (
        <EmptyState
          icon={Bell}
          title="No alerts yet"
          description="Turn on monitoring for a verified domain in Assets. When a scheduled scan finds something new, it shows up here."
        />
      ) : (
        <>
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs text-muted-foreground" data-testid="alerts-summary">
              {data?.unread ?? 0} unread · {alerts.length} shown
            </p>
            {(data?.unread ?? 0) > 0 && (
              <Button size="sm" variant="outline" className="h-8" disabled={readAll.isPending} onClick={() => readAll.mutate()}>
                <CheckCheck className="mr-1 h-3.5 w-3.5" /> Mark all read
              </Button>
            )}
          </div>
          <ul className="space-y-2" data-testid="alerts-list">
            {alerts.map((a) => (
              <AlertRow key={a.id} a={a} onRead={(id) => read.mutate(id)} />
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}
