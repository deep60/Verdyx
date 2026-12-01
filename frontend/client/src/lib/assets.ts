// Types, labels and rules for assets (components/assets-panel.tsx).
// The server enforces the rules in backend/api-gateway/src/handlers/assets.rs;
// this only decides what to show.

export const ASSETS = "/api/assets";

export type AssetStatus = "pending" | "verified" | "lapsed";
export type CheckResult = "found" | "missing" | "inconclusive";

export interface Asset {
  id: string;
  teamId: string | null;
  teamName: string | null;
  domain: string;
  status: AssetStatus;
  method: "dns" | "http" | null;
  verifiedAt: string | null;
  lastCheckedAt: string | null;
  lastCheckResult: CheckResult | null;
  lastCheckDetail: string | null;
  createdAt: string;
  dns: { name: string; type: "TXT"; value: string };
  http: { url: string; body: string };
}

export interface AssetList {
  assets: Asset[];
  yourRole: string;
  limit: number;
}

export interface VerifyResult {
  asset: Asset;
  result: CheckResult;
  checks: Record<"dns" | "http", { result: CheckResult; detail?: string }>;
}

export const ASSET_STATUS_LABELS: Record<AssetStatus, string> = {
  pending: "Not verified",
  verified: "Verified",
  lapsed: "Verification lapsed",
};

export function assetStatusClass(status: AssetStatus): string {
  switch (status) {
    case "verified":
      return "border-emerald-500/40 text-emerald-600 dark:text-emerald-400";
    case "lapsed":
      return "border-amber-500/40 text-amber-600 dark:text-amber-400";
    default:
      return "text-muted-foreground";
  }
}

export const canEditAssets = (role: string) => role !== "viewer";
export const canRemoveAssets = (role: string) => role === "owner" || role === "admin";

/** What a verification check means, in one sentence for a toast. */
export function verifySummary(r: VerifyResult): { title: string; description: string; bad: boolean } {
  if (r.result === "found") {
    const how = r.asset.method === "http" ? "the file" : "the DNS record";
    return { title: "Verified", description: `Verdyx found ${how} for ${r.asset.domain}.`, bad: false };
  }
  if (r.result === "inconclusive") {
    return {
      title: "Couldn't check",
      description:
        "A check couldn't run (DNS or the site didn't answer), so nothing changed. DNS changes can take a few minutes; try again shortly.",
      bad: true,
    };
  }
  return {
    title: "Not found yet",
    description: "Neither the DNS record nor the file has the token. Publish one of them and check again.",
    bad: true,
  };
}

/** A short line about the last check, for the row. */
export function lastCheckLine(a: Pick<Asset, "status" | "method" | "lastCheckResult" | "lastCheckDetail">): string | null {
  if (a.status === "verified") return a.method === "http" ? "Verified by file" : "Verified by DNS record";
  if (!a.lastCheckResult) return null;
  if (a.lastCheckResult === "found") return null;
  const what = a.lastCheckResult === "inconclusive" ? "Last check couldn't run" : "Last check didn't find the token";
  return a.lastCheckDetail ? `${what}: ${a.lastCheckDetail}` : what;
}
