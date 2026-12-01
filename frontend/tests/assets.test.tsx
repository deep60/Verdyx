import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AssetsPanel } from "@/components/assets-panel";
import { FindingsPanel } from "@/components/findings-panel";
import { toDashboardTab } from "@/lib/dashboard";
import { FINDINGS } from "@/lib/findings";
import {
  ASSETS,
  canEditAssets,
  canMonitor,
  canRemoveAssets,
  lastCheckLine,
  monitorBody,
  monitorChoice,
  monitoringLine,
  timeUntil,
  verifySummary,
  type Asset,
  type Monitoring,
  type VerifyResult,
} from "@/lib/assets";

const off: Monitoring = {
  enabled: false,
  state: "off",
  pausedReason: null,
  intervalHours: 24,
  nextScanAt: null,
  lastScanAt: null,
  lastScanId: null,
  lastError: null,
};

const asset: Asset = {
  id: "a1",
  teamId: null,
  teamName: null,
  domain: "example.com",
  status: "pending",
  method: null,
  verifiedAt: null,
  lastCheckedAt: null,
  lastCheckResult: null,
  lastCheckDetail: null,
  createdAt: "2026-12-01T10:00:00Z",
  dns: { name: "_verdyx-challenge.example.com", type: "TXT", value: "verdyx-site-verification=tok" },
  http: { url: "https://example.com/.well-known/verdyx-verification.txt", body: "tok" },
  monitoring: off,
};

function render(node: React.ReactNode, data: [unknown[], unknown][]) {
  const client = new QueryClient();
  client.setQueryData(["/api/orgs"], []);
  for (const [key, value] of data) client.setQueryData(key, value);
  return renderToStaticMarkup(<QueryClientProvider client={client}>{node}</QueryClientProvider>);
}

describe("assets", () => {
  it("only lets editors verify and owners or admins remove", () => {
    expect(canEditAssets("viewer")).toBe(false);
    expect(canEditAssets("member")).toBe(true);
    expect(canRemoveAssets("member")).toBe(false);
    expect(canRemoveAssets("admin")).toBe(true);
    expect(canRemoveAssets("owner")).toBe(true);
  });

  it("doesn't call a check that couldn't run a failure of the proof", () => {
    const r = (result: VerifyResult["result"], method: Asset["method"] = null): VerifyResult => ({
      asset: { ...asset, method },
      result,
      checks: { dns: { result }, http: { result } },
    });
    expect(verifySummary(r("found", "http")).description).toMatch(/found the file/);
    expect(verifySummary(r("found", "dns")).description).toMatch(/DNS record/);
    expect(verifySummary(r("inconclusive")).description).toMatch(/nothing changed/);
    expect(verifySummary(r("missing")).title).toBe("Not found yet");
  });

  it("explains the last check", () => {
    expect(lastCheckLine({ ...asset, status: "verified", method: "dns" })).toBe("Verified by DNS record");
    expect(lastCheckLine(asset)).toBeNull();
    expect(
      lastCheckLine({ ...asset, lastCheckResult: "inconclusive", lastCheckDetail: "DNS: timed out" }),
    ).toBe("Last check couldn't run: DNS: timed out");
    expect(toDashboardTab("#assets")).toBe("assets");
  });

  it("shows what to publish for an unverified domain", () => {
    const html = render(<AssetsPanel />, [[[ASSETS], { assets: [asset], yourRole: "owner", limit: 100 }]]);
    expect(html).toContain("example.com");
    expect(html).toContain("Not verified");
    expect(html).toContain("_verdyx-challenge.example.com");
    expect(html).toContain("verdyx-site-verification=tok");
    expect(html).toContain("/.well-known/verdyx-verification.txt");
    expect(html).toContain("0 of 1 verified");
  });

  it("marks findings on a verified domain", () => {
    const finding = {
      id: "f1",
      teamId: null,
      teamName: null,
      kind: "subdomain_takeover",
      rootDomain: "example.com",
      asset: "old.example.com",
      title: "Possible subdomain takeover of old.example.com (Heroku)",
      severity: "high",
      confidence: "likely",
      status: "new",
      evidence: {},
      firstSeen: "2026-12-01T10:00:00Z",
      lastSeen: "2026-12-01T10:00:00Z",
      lastCheckedAt: null,
      lastCheckResult: null,
      verified: true,
    };
    const html = render(<FindingsPanel />, [[[FINDINGS], { findings: [finding], counts: { new: 1 } }]]);
    expect(html).toContain("Your domain");
  });

  it("only offers monitoring on verified domains, and maps the choice to the request", () => {
    expect(canMonitor(asset)).toBe(false);
    expect(canMonitor({ ...asset, status: "verified" })).toBe(true);
    // A lapsed domain that's still monitored can be switched off.
    expect(canMonitor({ ...asset, status: "lapsed", monitoring: { ...off, enabled: true, state: "paused" } })).toBe(true);
    expect(monitorChoice(off)).toBe("off");
    expect(monitorChoice({ ...off, enabled: true, intervalHours: 168 })).toBe("168");
    expect(monitorBody("off")).toEqual({ enabled: false });
    expect(monitorBody("24")).toEqual({ enabled: true, intervalHours: 24 });
  });

  it("says how monitoring is going", () => {
    const ago = () => "2 hours ago";
    const until = () => "in 22 hours";
    const on: Monitoring = { ...off, enabled: true, state: "active" };
    expect(monitoringLine(off, ago, until)).toBeNull();
    expect(monitoringLine(on, ago, until)).toBe("first scan in a few minutes");
    expect(
      monitoringLine({ ...on, lastScanAt: "x", nextScanAt: "y" }, ago, until),
    ).toBe("Last scheduled scan 2 hours ago, next in 22 hours");
    expect(monitoringLine({ ...on, lastError: "the site couldn't be reached", nextScanAt: "y" }, ago, until)).toBe(
      "Last scheduled scan failed: the site couldn't be reached, next in 22 hours",
    );
    expect(monitoringLine({ ...on, state: "paused" }, ago, until)).toMatch(/paused until the domain is verified/);
    expect(monitoringLine({ ...off, lastError: "the person who turned monitoring on left the team" }, ago, until)).toMatch(
      /switched off: the person who turned monitoring on left the team/,
    );
    const now = Date.parse("2026-12-01T10:00:00Z");
    expect(timeUntil("2026-12-01T09:59:00Z", now)).toBe("soon");
    expect(timeUntil("2026-12-02T08:00:00Z", now)).toBe("in 22 hours");
    expect(timeUntil("2026-12-08T10:00:00Z", now)).toBe("in 7 days");
  });

  it("shows the monitoring control on a verified domain", () => {
    const verified: Asset = {
      ...asset,
      status: "verified",
      method: "dns",
      verifiedAt: "2026-12-01T10:00:00Z",
      monitoring: { ...off, enabled: true, state: "active", intervalHours: 24 },
    };
    const html = render(<AssetsPanel />, [
      [[ASSETS], { assets: [verified, asset], yourRole: "owner", limit: 100, monitorLimit: 20 }],
    ]);
    expect(html).toContain('data-testid="asset-monitoring"');
    expect(html.match(/data-testid="asset-monitoring"/g)).toHaveLength(1);
    expect(html).toContain('aria-label="Monitoring for example.com"');
    expect(html).toContain("1 monitored");
    // Viewers see the setting but can't change it.
    const viewer = render(<AssetsPanel />, [
      [[ASSETS], { assets: [verified], yourRole: "viewer", limit: 100, monitorLimit: 20 }],
    ]);
    expect(viewer).toContain("Scan daily");
    expect(viewer).not.toContain('aria-label="Monitoring for example.com"');
  });
});
