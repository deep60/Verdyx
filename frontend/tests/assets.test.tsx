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
  canRemoveAssets,
  lastCheckLine,
  verifySummary,
  type Asset,
  type VerifyResult,
} from "@/lib/assets";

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
});
