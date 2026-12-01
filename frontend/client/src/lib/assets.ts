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
  monitoring: Monitoring;
}

/** Scheduled scans of a verified asset (docs/design/monitoring.md). */
export interface Monitoring {
  enabled: boolean;
  state: "off" | "active" | "paused";
  pausedReason: string | null;
  intervalHours: 24 | 168;
  nextScanAt: string | null;
  lastScanAt: string | null;
  lastScanId: string | null;
  lastError: string | null;
}

export type MonitorChoice = "off" | "24" | "168";

export const MONITOR_LABELS: Record<MonitorChoice, string> = {
  off: "Not monitored",
  "24": "Scan daily",
  "168": "Scan weekly",
};

export function monitorChoice(m: Monitoring): MonitorChoice {
  return m.enabled ? (String(m.intervalHours) as MonitorChoice) : "off";
}

/** The request body for a choice. */
export function monitorBody(choice: MonitorChoice): { enabled: boolean; intervalHours?: number } {
  return choice === "off" ? { enabled: false } : { enabled: true, intervalHours: Number(choice) };
}

/** Monitoring can be turned on for verified assets, and off for any. */
export const canMonitor = (a: Pick<Asset, "status" | "monitoring">) => a.status === "verified" || a.monitoring.enabled;

/**
 * A short line on how monitoring is going, for the row. `ago` formats a past
 * time and `inTime` a future one (passed in so this stays testable).
 */
export function monitoringLine(
  m: Monitoring,
  ago: (iso: string) => string,
  inTime: (iso: string) => string,
): string | null {
  if (m.state === "off") return m.lastError ? `Monitoring was switched off: ${m.lastError}` : null;
  if (m.state === "paused") return "Monitoring paused until the domain is verified again";
  const parts: string[] = [];
  if (m.lastError) parts.push(`Last scheduled scan failed: ${m.lastError}`);
  else if (m.lastScanAt) parts.push(`Last scheduled scan ${ago(m.lastScanAt)}`);
  if (m.nextScanAt) parts.push(`next ${inTime(m.nextScanAt)}`);
  else parts.push("first scan in a few minutes");
  return parts.join(", ");
}

export interface AssetList {
  assets: Asset[];
  yourRole: string;
  limit: number;
  monitorLimit: number;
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

/** A future time, roughly: "in 3 hours". Past or imminent times read "soon". */
export function timeUntil(iso: string, now = Date.now()): string {
  const s = Math.round((new Date(iso).getTime() - now) / 1000);
  if (s < 60) return "soon";
  const m = Math.round(s / 60);
  if (m < 60) return `in ${m} ${m === 1 ? "minute" : "minutes"}`;
  const h = Math.round(m / 60);
  if (h < 48) return `in ${h} ${h === 1 ? "hour" : "hours"}`;
  return `in ${Math.round(h / 24)} days`;
}
