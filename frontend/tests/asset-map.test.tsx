import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AssetMap } from "@/components/asset-map";
import {
  dependentsUrl,
  groupMap,
  mapUrl,
  type AssetMap as AssetMapData,
  type MapRelationship,
} from "@/lib/asset-map";

const NOW = Date.parse("2026-12-05T12:00:00Z");
const OLD = "2026-11-01T10:00:00Z";
const RECENT = "2026-12-04T10:00:00Z";

let n = 0;
const rel = (
  type: MapRelationship["type"],
  source: string,
  target: string,
  extra: Partial<MapRelationship> = {},
): MapRelationship => ({
  id: `r${n++}`,
  type,
  source,
  target,
  confidence: "high",
  check: "dns",
  evidence: {},
  firstSeen: OLD,
  lastSeen: RECENT,
  endedAt: null,
  ...extra,
});

const map: AssetMapData = {
  domain: "example.com",
  lastScanAt: RECENT,
  truncated: false,
  entities: [
    { id: "d", kind: "domain", name: "example.com", label: "example.com" },
    { id: "www", kind: "host", name: "www.example.com", label: "www.example.com", openFindings: 0 },
    { id: "old", kind: "host", name: "old.example.com", label: "old.example.com", openFindings: 2 },
    { id: "static", kind: "host", name: "static.example.com", label: "static.example.com", openFindings: 0 },
    { id: "ip", kind: "ip", name: "203.0.113.7", label: "203.0.113.7" },
    { id: "cf", kind: "provider", name: "aws-cloudfront", label: "AWS CloudFront" },
    { id: "heroku", kind: "provider", name: "heroku", label: "Heroku" },
    { id: "jsd", kind: "external_host", name: "cdn.jsdelivr.net", label: "cdn.jsdelivr.net" },
    { id: "gw", kind: "provider", name: "google-workspace", label: "Google Workspace" },
    { id: "le", kind: "ca", name: "let's encrypt", label: "Let's Encrypt" },
    { id: "nginx", kind: "software", name: "nginx", label: "nginx" },
  ],
  relationships: [
    rel("has_subdomain", "d", "www", { check: "subdomains" }),
    rel("has_subdomain", "d", "old", { check: "subdomains" }),
    rel("resolves_to", "www", "ip"),
    rel("hosted_on", "www", "cf"),
    rel("hosted_on", "old", "heroku", { endedAt: "2026-12-03T10:00:00Z" }),
    rel("loads_script_from", "www", "jsd", { check: "javascript", firstSeen: RECENT }),
    rel("loads_script_from", "www", "static", { check: "javascript" }),
    rel("sends_mail_via", "d", "gw", { check: "email" }),
    rel("certificate_from", "www", "le", { check: "tls" }),
    rel("runs", "www", "nginx", { check: "cve", confidence: "medium", evidence: { version: "1.18.0" } }),
  ],
};

function render(node: React.ReactNode, data: [unknown[], unknown][]) {
  const client = new QueryClient();
  for (const [key, value] of data) client.setQueryData(key, value);
  return renderToStaticMarkup(<QueryClientProvider client={client}>{node}</QueryClientProvider>);
}

describe("asset map", () => {
  it("builds its URLs, with the team when there is one", () => {
    expect(mapUrl("example.com", null)).toBe("/api/assets/map?domain=example.com");
    expect(mapUrl("example.com", "t 1")).toBe("/api/assets/map?domain=example.com&teamId=t%201");
    expect(dependentsUrl("e1", null)).toBe("/api/assets/dependents?entity=e1");
  });

  it("groups third parties by how they're used", () => {
    const g = groupMap(map, NOW);
    expect(g.hosting.map((p) => [p.label, p.users, !!p.endedAt])).toEqual([
      ["AWS CloudFront", 1, false],
      ["Heroku", 0, true],
    ]);
    // The domain's own hosts aren't third-party scripts.
    expect(g.scripts.map((p) => p.label)).toEqual(["cdn.jsdelivr.net"]);
    expect(g.mail.map((p) => p.label)).toEqual(["Google Workspace"]);
    expect(g.ca.map((p) => p.label)).toEqual(["Let's Encrypt"]);
    expect(g.software[0].versions).toEqual(["1.18.0"]);
  });

  it("marks recent arrivals as new, but not the first scan's baseline", () => {
    const g = groupMap(map, NOW);
    expect(g.scripts[0].isNew).toBe(true);
    expect(g.hosting[0].isNew).toBe(false);
    // A week later it's no longer new.
    expect(groupMap(map, NOW + 8 * 24 * 3600_000).scripts[0].isNew).toBe(false);
  });

  it("lists hosts with what they point at and their open issues first", () => {
    const g = groupMap(map, NOW);
    expect(g.hosts.map((h) => h.name)).toEqual(["old.example.com", "www.example.com"]);
    const www = g.hosts.find((h) => h.name === "www.example.com")!;
    expect(www.hostedOn).toEqual(["AWS CloudFront"]);
    expect(www.ips).toEqual(["203.0.113.7"]);
    // Ended relationships don't count as current hosting.
    expect(g.hosts[0].hostedOn).toEqual([]);
  });

  it("renders the groups and hosts", () => {
    const html = render(<AssetMap domain="example.com" teamId={null} />, [[[mapUrl("example.com", null)], map]]);
    expect(html).toContain('data-testid="asset-map"');
    expect(html).toContain('data-testid="map-group-hosting"');
    expect(html).toContain("AWS CloudFront");
    expect(html).toContain("2 issues");
    expect(html).toContain("1.18.0");
    expect(html).toContain("Ended relationships stay for 30 days.");
  });

  it("says how the map fills in when there's nothing yet", () => {
    const empty = { ...map, lastScanAt: null, entities: [], relationships: [] };
    const html = render(<AssetMap domain="example.com" teamId="t1" />, [[[mapUrl("example.com", "t1")], empty]]);
    expect(html).toContain('data-testid="asset-map-empty"');
    expect(html).toContain("run one from Findings");
  });
});
