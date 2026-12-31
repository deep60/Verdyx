import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, Copy, Globe2, Loader2, Network, Plus, Radar, ShieldCheck, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { AssetMap } from "@/components/asset-map";
import { EmptyState } from "@/components/empty-state";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { openTeams, serverMessage, type TeamSummary } from "@/lib/teams";
import { timeAgo } from "@/lib/live-hunts";
import { cn } from "@/lib/utils";
import {
  ASSETS,
  ASSET_STATUS_LABELS,
  assetStatusClass,
  canEditAssets,
  canMonitor,
  canRemoveAssets,
  lastCheckLine,
  MONITOR_LABELS,
  monitorBody,
  monitorChoice,
  monitoringLine,
  timeUntil,
  verifySummary,
  type Asset,
  type AssetList,
  type MonitorChoice,
  type VerifyResult,
} from "@/lib/assets";

function listUrl(scope: string): string {
  return scope === "personal" ? ASSETS : `${ASSETS}?teamId=${encodeURIComponent(scope)}`;
}

function CopyField({ label, value }: { label: string; value: string }) {
  const { toast } = useToast();
  return (
    <div className="space-y-0.5">
      <p className="text-[11px] text-muted-foreground">{label}</p>
      <div className="flex items-center gap-1">
        <code className="min-w-0 flex-1 break-all rounded bg-muted/40 px-2 py-1 font-mono text-[11px]">{value}</code>
        <Button
          type="button"
          size="icon"
          variant="ghost"
          className="h-7 w-7 shrink-0"
          aria-label={`Copy ${label}`}
          onClick={() =>
            navigator.clipboard?.writeText(value).then(
              () => toast({ title: "Copied" }),
              () => toast({ title: "Couldn't copy", variant: "destructive" }),
            )
          }
        >
          <Copy className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}

function AssetRow({ a, role, onChanged }: { a: Asset; role: string; onChanged: () => void }) {
  const { toast } = useToast();
  const [open, setOpen] = useState(a.status !== "verified");
  const [showMap, setShowMap] = useState(false);
  const failed = (title: string) => (err: unknown) =>
    toast({ title, description: serverMessage(err, "Please try again."), variant: "destructive" });

  const verify = useMutation({
    mutationFn: async () => (await apiRequest("POST", `${ASSETS}/${a.id}/verify`)).json(),
    onSuccess: (r: VerifyResult) => {
      onChanged();
      const s = verifySummary(r);
      toast({ title: s.title, description: s.description, variant: s.bad ? "destructive" : undefined });
      if (r.result === "found") setOpen(false);
    },
    onError: failed("Couldn't check"),
  });
  const remove = useMutation({
    mutationFn: async () => apiRequest("DELETE", `${ASSETS}/${a.id}`),
    onSuccess: onChanged,
    onError: failed("Couldn't remove"),
  });

  const monitor = useMutation({
    mutationFn: async (choice: MonitorChoice) =>
      (await apiRequest("PUT", `${ASSETS}/${a.id}/monitor`, monitorBody(choice))).json(),
    onSuccess: (updated: Asset) => {
      onChanged();
      const m = updated.monitoring;
      toast({
        title: m.enabled ? "Monitoring on" : "Monitoring off",
        description: m.enabled
          ? `${a.domain} will be scanned ${m.intervalHours === 24 ? "daily" : "weekly"}. The first scan is the baseline; after that, new live subdomains, new issues, reopened issues and new third parties are sent to your webhooks as monitor.changed.`
          : `${a.domain} won't be scanned on a schedule.`,
      });
    },
    onError: failed("Couldn't change monitoring"),
  });

  const line = lastCheckLine(a);
  const monitorLine = monitoringLine(a.monitoring, timeAgo, timeUntil);
  return (
    <li className="rounded-md border border-border/60 p-3" data-testid="asset-row">
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="flex min-w-0 flex-1 items-center gap-2 text-left" onClick={() => setOpen(!open)} aria-expanded={open}>
          <span className="truncate font-mono text-sm font-medium">{a.domain}</span>
          <Badge variant="outline" className={cn("text-[10px]", assetStatusClass(a.status))}>
            {a.status === "verified" && <BadgeCheck className="mr-1 h-3 w-3" />}
            {ASSET_STATUS_LABELS[a.status]}
          </Badge>
        </button>
        <Button
          size="sm"
          variant={showMap ? "secondary" : "ghost"}
          className="h-8"
          onClick={() => setShowMap(!showMap)}
          aria-expanded={showMap}
          data-testid="button-asset-map"
        >
          <Network className="mr-1 h-3.5 w-3.5" />
          Map
        </Button>
        {canEditAssets(role) && (
          <Button
            size="sm"
            variant={a.status === "verified" ? "outline" : "default"}
            className="h-8"
            onClick={() => verify.mutate()}
            disabled={verify.isPending}
            data-testid="button-verify-asset"
          >
            {verify.isPending ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="mr-1 h-3.5 w-3.5" />}
            {a.status === "verified" ? "Check again" : "Verify"}
          </Button>
        )}
        {canRemoveAssets(role) && (
          <Button
            size="icon"
            variant="ghost"
            className="h-8 w-8"
            aria-label={`Remove ${a.domain}`}
            disabled={remove.isPending}
            onClick={() => {
              if (window.confirm(`Remove ${a.domain} from your assets? You'd need to verify it again to add it back.`)) remove.mutate();
            }}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        )}
      </div>
      <p className="mt-1 flex flex-wrap gap-x-3 text-xs text-muted-foreground">
        {a.verifiedAt && <span>confirmed {timeAgo(a.verifiedAt)}</span>}
        {line && <span>{line}</span>}
        {a.teamName && <span>· {a.teamName}</span>}
      </p>
      {canMonitor(a) && (
        <div className="mt-2 flex flex-wrap items-center gap-2" data-testid="asset-monitoring">
          <Radar
            className={cn("h-3.5 w-3.5", a.monitoring.state === "active" ? "text-primary" : "text-muted-foreground")}
          />
          {canEditAssets(role) ? (
            <Select
              value={monitorChoice(a.monitoring)}
              onValueChange={(v) => monitor.mutate(v as MonitorChoice)}
              disabled={monitor.isPending}
            >
              <SelectTrigger className="h-7 w-[150px] text-xs" aria-label={`Monitoring for ${a.domain}`}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(MONITOR_LABELS) as MonitorChoice[]).map((c) => (
                  <SelectItem key={c} value={c} disabled={c !== "off" && a.status !== "verified"}>
                    {MONITOR_LABELS[c]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : (
            <span className="text-xs">{MONITOR_LABELS[monitorChoice(a.monitoring)]}</span>
          )}
          {monitorLine && (
            <span
              className={cn(
                "text-xs",
                a.monitoring.lastError || a.monitoring.state === "paused"
                  ? "text-amber-600 dark:text-amber-400"
                  : "text-muted-foreground",
              )}
            >
              {monitorLine}
            </span>
          )}
        </div>
      )}
      {!canMonitor(a) && a.monitoring.lastError && (
        <p className="mt-1 text-xs text-amber-600 dark:text-amber-400">{monitorLine}</p>
      )}

      {showMap && (
        <div className="mt-3 border-t border-border/50 pt-3">
          <AssetMap domain={a.domain} teamId={a.teamId} />
        </div>
      )}

      {open && (
        <div className="mt-3 space-y-3 border-t border-border/50 pt-3" data-testid="asset-instructions">
          <p className="text-xs">
            Prove you control <span className="font-mono">{a.domain}</span> with <strong>either</strong> of these, then
            press Verify. One proof covers its subdomains. Leave it in place: Verdyx checks again every day, and the
            verification lapses if it&apos;s gone.
          </p>
          <div className="space-y-2 rounded border border-border/60 p-2">
            <p className="text-xs font-medium">Option 1: a DNS TXT record</p>
            <CopyField label="Name" value={a.dns.name} />
            <CopyField label="Value" value={a.dns.value} />
          </div>
          <div className="space-y-2 rounded border border-border/60 p-2">
            <p className="text-xs font-medium">Option 2: a file on your site (HTTPS)</p>
            <CopyField label="URL" value={a.http.url} />
            <CopyField label="Contents" value={a.http.body} />
          </div>
        </div>
      )}
    </li>
  );
}

/**
 * Assets: the domains a person or team has proved they control. Verified
 * ones can be monitored: scanned on a schedule, with alerts on new things.
 */
export function AssetsPanel() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [domain, setDomain] = useState("");
  const [scope, setScope] = useState("personal");
  const { data: teams = [] } = useQuery<TeamSummary[]>({ queryKey: ["/api/orgs"], select: openTeams });
  const listKey = [listUrl(scope)];
  const { data, isLoading, isError, refetch } = useQuery<AssetList>({ queryKey: listKey });
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: listKey });
    // Findings show whether their domain is verified.
    queryClient.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith("/api/findings") });
  };
  const role = data?.yourRole ?? "viewer";

  const add = useMutation({
    mutationFn: async () =>
      (await apiRequest("POST", ASSETS, { domain: domain.trim(), teamId: scope === "personal" ? null : scope })).json(),
    onSuccess: (a: Asset) => {
      setDomain("");
      refresh();
      toast({
        title: a.status === "verified" ? "Already verified" : "Added",
        description:
          a.status === "verified" ? `${a.domain} is already in this inventory.` : `Now prove you control ${a.domain}.`,
      });
    },
    onError: (err) =>
      toast({ title: "Couldn't add", description: serverMessage(err, "Please try again."), variant: "destructive" }),
  });

  const assets = data?.assets ?? [];
  const verified = assets.filter((a) => a.status === "verified").length;

  return (
    <Card className="space-y-5 p-5 sm:p-6" data-testid="assets-panel">
      <div>
        <h2 className="flex items-center gap-2 text-lg font-medium tracking-tight">
          <Globe2 className="h-5 w-5 text-primary" /> Assets
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">
          The domains you own. Verify each one with a DNS record or a file, so Verdyx knows it&apos;s yours: findings on
          a verified domain are marked as yours, and verified domains can be monitored: scanned daily or weekly, with a
          webhook alert when a new subdomain, issue or third party turns up. Map shows what each domain is made of,
          from its findings scans: hosts, hosting, scripts, mail, certificates and software.
        </p>
      </div>

      <form
        className="flex flex-col gap-2 sm:flex-row"
        onSubmit={(e) => {
          e.preventDefault();
          if (domain.trim()) add.mutate();
        }}
      >
        <Input
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          placeholder="example.com"
          className="h-9"
          aria-label="Domain to add"
          data-testid="input-asset-domain"
        />
        <Select value={scope} onValueChange={setScope}>
          <SelectTrigger className="h-9 sm:w-[180px]" aria-label="Whose assets">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="personal">My assets</SelectItem>
            {teams.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                Team: {t.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button
          type="submit"
          size="sm"
          className="h-9 shrink-0"
          disabled={!domain.trim() || add.isPending || !canEditAssets(role)}
          data-testid="button-add-asset"
        >
          {add.isPending ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Plus className="mr-1 h-3.5 w-3.5" />}
          Add domain
        </Button>
      </form>

      {isError ? (
        <p className="text-sm text-destructive">
          Couldn&apos;t load assets.{" "}
          <button type="button" className="underline" onClick={() => refetch()}>
            Retry
          </button>
        </p>
      ) : isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : assets.length === 0 ? (
        <EmptyState
          icon={Globe2}
          title="No assets yet"
          description="Add a domain you own, then verify it with a DNS record or a file."
        />
      ) : (
        <>
          <p className="text-xs text-muted-foreground" data-testid="assets-summary">
            {verified} of {assets.length} verified · {assets.filter((a) => a.monitoring?.enabled).length} monitored (up
            to {data?.monitorLimit ?? 20}) · up to {data?.limit ?? 100} domains
          </p>
          <ul className="space-y-2" data-testid="assets-list">
            {assets.map((a) => (
              <AssetRow key={a.id} a={a} role={role} onChanged={refresh} />
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}
