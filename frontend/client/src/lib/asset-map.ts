// Asset relationships: what a domain is made of. See
// docs/design/asset-relationships.md.

export type EntityKind = "domain" | "host" | "ip" | "provider" | "external_host" | "ca" | "software";
export type RelationshipType =
  | "has_subdomain"
  | "resolves_to"
  | "aliases"
  | "hosted_on"
  | "loads_script_from"
  | "sends_mail_via"
  | "certificate_from"
  | "runs";

export interface MapEntity {
  id: string;
  kind: EntityKind;
  name: string;
  label: string;
  /** Hosts only: open findings about this host. */
  openFindings?: number;
}

export interface MapRelationship {
  id: string;
  type: RelationshipType;
  source: string;
  target: string;
  confidence: "high" | "medium" | "low";
  check: string;
  evidence: Record<string, unknown>;
  firstSeen: string;
  lastSeen: string;
  endedAt: string | null;
}

export interface AssetMap {
  domain: string;
  lastScanAt: string | null;
  truncated: boolean;
  entities: MapEntity[];
  relationships: MapRelationship[];
}

export interface Dependent {
  rootDomain: string;
  type: RelationshipType;
  check: string;
  lastSeen: string;
  source: MapEntity;
}

export interface Dependents {
  entity: MapEntity;
  domains: number;
  dependents: Dependent[];
}

const withTeam = (url: string, teamId: string | null) =>
  teamId ? `${url}&teamId=${encodeURIComponent(teamId)}` : url;

export function mapUrl(domain: string, teamId: string | null): string {
  return withTeam(`/api/assets/map?domain=${encodeURIComponent(domain)}`, teamId);
}

export function dependentsUrl(entityId: string, teamId: string | null): string {
  return withTeam(`/api/assets/dependents?entity=${encodeURIComponent(entityId)}`, teamId);
}

/** How a dependent uses an entity, in a few words. */
export const USE_LABELS: Record<RelationshipType, string> = {
  has_subdomain: "subdomain",
  resolves_to: "resolves to it",
  aliases: "points at it (CNAME)",
  hosted_on: "hosted on it",
  loads_script_from: "loads scripts from it",
  sends_mail_via: "sends mail through it",
  certificate_from: "certificate from it",
  runs: "runs it",
};

/** A provider, outside host, CA or piece of software, and how many use it. */
export interface Party {
  id: string;
  label: string;
  kind: EntityKind;
  /** Distinct current sources (hosts, or the domain for mail). */
  users: number;
  /** Set when every relationship to it has ended: the latest end. */
  endedAt: string | null;
  /** First seen recently, after the domain's first scan. */
  isNew: boolean;
  /** Software only: the versions seen. */
  versions: string[];
}

export interface HostRow {
  id: string;
  name: string;
  openFindings: number;
  hostedOn: string[];
  ips: string[];
  aliases: string[];
  /** Set when it's no longer a subdomain seen in certificate logs. */
  endedAt: string | null;
}

export interface MapGroups {
  hosts: HostRow[];
  hosting: Party[];
  scripts: Party[];
  mail: Party[];
  ca: Party[];
  software: Party[];
}

const NEW_DAYS = 7;
const HOUR = 3600_000;

const latest = (dates: string[]) => dates.reduce((a, b) => (Date.parse(b) > Date.parse(a) ? b : a));

/** Groups a map for display: hosts, then third parties by how they're used. */
export function groupMap(m: AssetMap, now = Date.now()): MapGroups {
  const byId = new Map(m.entities.map((e) => [e.id, e]));
  const rels = m.relationships;
  const baseline = rels.length ? Math.min(...rels.map((r) => Date.parse(r.firstSeen))) : 0;

  const parties = (types: RelationshipType[]): Party[] => {
    const grouped = new Map<string, MapRelationship[]>();
    for (const r of rels) {
      if (!types.includes(r.type)) continue;
      grouped.set(r.target, [...(grouped.get(r.target) ?? []), r]);
    }
    const out: Party[] = [];
    for (const [id, list] of Array.from(grouped.entries())) {
      const e = byId.get(id);
      if (!e) continue;
      const current = list.filter((r) => !r.endedAt);
      const first = Math.min(...list.map((r) => Date.parse(r.firstSeen)));
      const versions = Array.from(
        new Set(current.map((r) => r.evidence.version).filter((v): v is string => typeof v === "string" && v !== "")),
      );
      out.push({
        id,
        label: e.label,
        kind: e.kind,
        users: new Set(current.map((r) => r.source)).size,
        endedAt: current.length ? null : latest(list.map((r) => r.endedAt!)),
        isNew: first - baseline > HOUR && now - first < NEW_DAYS * 24 * HOUR,
        versions,
      });
    }
    // Current before ended, most used first.
    return out.sort((a, b) => Number(!!a.endedAt) - Number(!!b.endedAt) || b.users - a.users || a.label.localeCompare(b.label));
  };

  const hosts = new Map<string, HostRow>();
  const host = (id: string): HostRow | null => {
    const e = byId.get(id);
    if (!e || e.kind !== "host") return null;
    let row = hosts.get(id);
    if (!row) {
      row = { id, name: e.name, openFindings: e.openFindings ?? 0, hostedOn: [], ips: [], aliases: [], endedAt: null };
      hosts.set(id, row);
    }
    return row;
  };
  for (const r of rels) {
    if (r.type === "has_subdomain") {
      const row = host(r.target);
      if (row && r.endedAt) row.endedAt = r.endedAt;
      continue;
    }
    const row = host(r.source);
    const target = byId.get(r.target);
    if (!row || !target || r.endedAt) continue;
    if (r.type === "hosted_on") row.hostedOn.push(target.label);
    if (r.type === "resolves_to") row.ips.push(target.name);
    if (r.type === "aliases") row.aliases.push(target.name);
  }

  return {
    hosts: Array.from(hosts.values()).sort(
      (a, b) => Number(!!a.endedAt) - Number(!!b.endedAt) || b.openFindings - a.openFindings || a.name.localeCompare(b.name),
    ),
    hosting: parties(["hosted_on"]),
    scripts: parties(["loads_script_from"]).filter((p) => p.kind !== "host"),
    mail: parties(["sends_mail_via"]),
    ca: parties(["certificate_from"]),
    software: parties(["runs"]),
  };
}
