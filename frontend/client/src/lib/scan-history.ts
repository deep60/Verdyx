// Types and wording for scan history (components/scan-history.tsx).
// Comparisons come from `compare` in backend/api-gateway/src/handlers/scan_runs.rs.

export const SCANS = "/api/findings/scans";

export function scansUrl(scope: string): string {
  return scope === "personal" ? SCANS : `${SCANS}?teamId=${encodeURIComponent(scope)}`;
}

export interface ScanRun {
  id: string;
  teamId: string | null;
  teamName: string | null;
  rootDomain: string;
  targetUrl: string;
  scannerVersion: string;
  status: "complete" | "incomplete";
  incomplete: string[];
  detected: number;
  new: number;
  seenAgain: number;
  reopened: number;
  subdomainsTotal: number;
  subdomainsLive: number;
  subdomainsTruncated: boolean;
  startedAt: string;
  durationMs: number;
}

export interface ScanChanges {
  newSubdomains: string[];
  goneSubdomains: string[];
  newFindings: string[];
  notSeenFindings: string[];
  notCompared: string[];
  previousScanId: string;
  previousStartedAt: string;
  sameScanner: boolean;
}

export interface ScanRunDetail extends ScanRun {
  liveSubdomains: string[];
  changes: ScanChanges | null;
  findings: { id: string; title: string; severity: string; status: string; firstFoundHere: boolean }[];
}

export interface ScanRunList {
  scans: ScanRun[];
}

/** One line on what changed since the run before. */
export function changeSummary(c: ScanChanges | null): string {
  if (!c) return "First scan of this domain, so there's nothing to compare yet.";
  const parts: string[] = [];
  const n = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;
  if (c.newSubdomains.length) parts.push(n(c.newSubdomains.length, "new live subdomain", "new live subdomains"));
  if (c.goneSubdomains.length) parts.push(n(c.goneSubdomains.length, "subdomain no longer live", "subdomains no longer live"));
  if (c.newFindings.length) parts.push(n(c.newFindings.length, "new issue", "new issues"));
  if (c.notSeenFindings.length) parts.push(n(c.notSeenFindings.length, "issue not seen this time", "issues not seen this time"));
  let line = parts.length ? `Since the last scan: ${parts.join(", ")}.` : "No changes since the last scan.";
  if (c.notCompared.length) line += ` Not compared: ${c.notCompared.join(", ")}, because a check didn't finish or the list was cut short.`;
  if (!c.sameScanner) line += " The scanner changed between these runs, so some differences may come from that.";
  return line;
}

const EMAIL_ISSUES: Record<string, string> = {
  "dmarc-missing": "No DMARC record",
  "dmarc-none": "DMARC only monitors",
  "dmarc-invalid": "Broken DMARC",
  "spf-missing": "No SPF record",
  "spf-multiple": "Several SPF records",
  "spf-allow-all": "SPF allows any server",
};

const TLS_ISSUES: Record<string, string> = {
  "cert-expired": "Expired TLS certificate",
  "cert-expiring": "TLS certificate expiring soon",
  "cert-not-yet-valid": "TLS certificate not valid yet",
  "cert-wrong-name": "TLS certificate for the wrong name",
  "cert-untrusted": "Untrusted TLS certificate",
};

/** A finding fingerprint as something readable. */
export function describeFingerprint(fp: string): string {
  if (fp.startsWith("takeover:")) return `Takeover risk on ${fp.slice("takeover:".length)}`;
  if (fp.startsWith("key:")) {
    const [, , kind, masked] = fp.split(":");
    return `${kind} ${masked ?? ""}`.trim();
  }
  if (fp.startsWith("email:")) {
    const [, domain, issue] = fp.split(":");
    return `${EMAIL_ISSUES[issue] ?? "Email spoofing risk"} on ${domain}`;
  }
  if (fp.startsWith("file:")) return `Exposed file ${fp.slice("file:".length)}`;
  if (fp.startsWith("tls:")) {
    const [, host, issue] = fp.split(":");
    return `${TLS_ISSUES[issue] ?? "TLS certificate issue"} on ${host}`;
  }
  if (fp.startsWith("cve:")) {
    const [, host, component] = fp.split(":");
    const at = component?.lastIndexOf("@") ?? -1;
    const what = at > 0 ? `${component.slice(0, at)} ${component.slice(at + 1)}` : component;
    return `Possibly vulnerable ${what} on ${host}`;
  }
  return fp;
}

export function formatDuration(ms: number): string {
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(ms < 10_000 ? 1 : 0)} s`;
}
