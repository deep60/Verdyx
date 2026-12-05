import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Loader2, Network, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { timeAgo } from "@/lib/live-hunts";
import { cn } from "@/lib/utils";
import {
  dependentsUrl,
  groupMap,
  mapUrl,
  USE_LABELS,
  type AssetMap as AssetMapData,
  type Dependents,
  type HostRow,
  type Party,
} from "@/lib/asset-map";

const HOSTS_SHOWN = 25;

function PartyChip({ p, selected, onSelect }: { p: Party; selected: boolean; onSelect: () => void }) {
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-pressed={selected}
      className={cn(
        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px]",
        selected ? "border-primary bg-primary/10" : "border-border/60 hover:bg-muted/50",
        p.endedAt && "text-muted-foreground line-through decoration-muted-foreground/50",
      )}
      data-testid="map-party"
    >
      <span className="font-medium">{p.label}</span>
      {p.versions.length > 0 && <span className="font-mono">{p.versions.join(", ")}</span>}
      {p.users > 0 && <span className="text-muted-foreground">({p.users})</span>}
      {p.isNew && !p.endedAt && (
        <Badge variant="outline" className="h-4 border-amber-500/50 px-1 text-[9px] text-amber-600 dark:text-amber-400">
          new
        </Badge>
      )}
      {p.endedAt && <span className="no-underline">ended {timeAgo(p.endedAt)}</span>}
    </button>
  );
}

function DependentsList({ id, teamId, onClose }: { id: string; teamId: string | null; onClose: () => void }) {
  const { data, isLoading, isError } = useQuery<Dependents>({ queryKey: [dependentsUrl(id, teamId)] });
  return (
    <div className="rounded border border-primary/40 bg-primary/5 p-2" data-testid="map-dependents">
      <div className="flex items-start gap-2">
        <p className="flex-1 text-xs">
          {isLoading && <Loader2 className="inline h-3 w-3 animate-spin" />}
          {isError && "Couldn't load what depends on this."}
          {data && (
            <>
              <span className="font-medium">{data.entity.label}</span>: used by {data.dependents.length}{" "}
              {data.dependents.length === 1 ? "thing" : "things"} across {data.domains}{" "}
              {data.domains === 1 ? "domain" : "domains"}. If it has an incident or is compromised, these are affected.
            </>
          )}
        </p>
        <Button type="button" size="icon" variant="ghost" className="h-5 w-5" aria-label="Close" onClick={onClose}>
          <X className="h-3 w-3" />
        </Button>
      </div>
      {data && data.dependents.length > 0 && (
        <ul className="mt-1 max-h-48 space-y-0.5 overflow-y-auto">
          {data.dependents.map((d) => (
            <li key={`${d.rootDomain}:${d.source.id}:${d.type}`} className="text-[11px] text-muted-foreground">
              <span className="font-mono text-foreground">{d.source.name}</span> {USE_LABELS[d.type]}
              {d.rootDomain !== d.source.name && !d.source.name.endsWith(`.${d.rootDomain}`) && ` (${d.rootDomain})`}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function HostLine({ h }: { h: HostRow }) {
  return (
    <li className={cn("flex flex-wrap items-center gap-x-2 text-[11px]", h.endedAt && "text-muted-foreground")}>
      <span className={cn("font-mono", !h.endedAt && "text-foreground")}>{h.name}</span>
      {h.hostedOn.length > 0 && <span>→ {h.hostedOn.join(", ")}</span>}
      {h.hostedOn.length === 0 && h.aliases.length > 0 && <span className="font-mono">→ {h.aliases.join(", ")}</span>}
      {h.ips.length > 0 && <span className="font-mono text-muted-foreground">{h.ips.slice(0, 3).join(", ")}</span>}
      {h.openFindings > 0 && (
        <Badge variant="outline" className="h-4 border-orange-500/50 px-1 text-[9px] text-orange-600 dark:text-orange-400">
          {h.openFindings} {h.openFindings === 1 ? "issue" : "issues"}
        </Badge>
      )}
      {h.endedAt && <span>no longer listed, {timeAgo(h.endedAt)}</span>}
    </li>
  );
}

/**
 * What a domain is made of, from its findings scans: its hosts, and the
 * providers, script hosts, mail services, CAs and software they use. Click
 * one to see everything that depends on it.
 */
export function AssetMap({ domain, teamId }: { domain: string; teamId: string | null }) {
  const { data, isLoading, isError, refetch } = useQuery<AssetMapData>({ queryKey: [mapUrl(domain, teamId)] });
  const [selected, setSelected] = useState<string | null>(null);
  const [allHosts, setAllHosts] = useState(false);

  if (isLoading) return <p className="text-xs text-muted-foreground">Loading the map…</p>;
  if (isError || !data)
    return (
      <p className="text-xs text-destructive">
        Couldn&apos;t load the map.{" "}
        <button type="button" className="underline" onClick={() => refetch()}>
          Retry
        </button>
      </p>
    );
  if (data.relationships.length === 0)
    return (
      <p className="text-xs text-muted-foreground" data-testid="asset-map-empty">
        Nothing recorded yet. The map fills in from each findings scan of {domain}: run one from Findings, or turn on
        monitoring.
      </p>
    );

  const g = groupMap(data);
  const groups: [string, Party[]][] = [
    ["Hosting", g.hosting],
    ["Scripts", g.scripts],
    ["Mail", g.mail],
    ["Certificates", g.ca],
    ["Software", g.software],
  ];
  const hosts = allHosts ? g.hosts : g.hosts.slice(0, HOSTS_SHOWN);
  const select = (id: string) => setSelected(selected === id ? null : id);

  return (
    <div className="space-y-3" data-testid="asset-map">
      <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
        <Network className="h-3.5 w-3.5" />
        {data.lastScanAt ? `From findings scans, the latest ${timeAgo(data.lastScanAt)}.` : "From findings scans."} Ended
        relationships stay for 30 days.
        {data.truncated && " Only part of the map is shown."}
      </p>

      <div className="space-y-1.5">
        <p className="text-xs font-medium">Third parties and software</p>
        {groups
          .filter(([, list]) => list.length > 0)
          .map(([name, list]) => (
            <div key={name} className="flex flex-wrap items-center gap-1" data-testid={`map-group-${name.toLowerCase()}`}>
              <span className="w-24 shrink-0 text-[11px] text-muted-foreground">{name}</span>
              {list.map((p) => (
                <PartyChip key={p.id} p={p} selected={selected === p.id} onSelect={() => select(p.id)} />
              ))}
            </div>
          ))}
        {selected && <DependentsList id={selected} teamId={teamId} onClose={() => setSelected(null)} />}
      </div>

      {g.hosts.length > 0 && (
        <div>
          <p className="text-xs font-medium">Hosts ({g.hosts.filter((h) => !h.endedAt).length})</p>
          <ul className="mt-1 space-y-0.5" data-testid="map-hosts">
            {hosts.map((h) => (
              <HostLine key={h.id} h={h} />
            ))}
          </ul>
          {g.hosts.length > HOSTS_SHOWN && (
            <button type="button" className="mt-1 text-[11px] underline" onClick={() => setAllHosts(!allHosts)}>
              {allHosts ? "Show fewer" : `Show all ${g.hosts.length}`}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
