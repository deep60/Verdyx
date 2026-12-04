import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ScanHistory } from "@/components/scan-history";
import { changeSummary, describeFingerprint, formatDuration, SCANS, type ScanChanges, type ScanRun } from "@/lib/scan-history";

const changes: ScanChanges = {
  newSubdomains: ["new.example.com"],
  goneSubdomains: [],
  newFindings: ["takeover:new.example.com"],
  notSeenFindings: ["key:example.com:Stripe key:sk_live_…abcd"],
  notCompared: [],
  previousScanId: "s0",
  previousStartedAt: "2026-12-01T09:00:00Z",
  sameScanner: true,
};

const run: ScanRun = {
  id: "s1",
  teamId: null,
  teamName: null,
  rootDomain: "example.com",
  targetUrl: "https://example.com/",
  scannerVersion: "verdyx-recon/3.0",
  status: "incomplete",
  incomplete: ["javascript"],
  detected: 2,
  new: 1,
  seenAgain: 1,
  reopened: 0,
  subdomainsTotal: 12,
  subdomainsLive: 5,
  subdomainsTruncated: false,
  startedAt: "2026-12-01T10:00:00Z",
  durationMs: 8400,
};

describe("scan history", () => {
  it("says what changed, and what couldn't be compared", () => {
    expect(changeSummary(null)).toMatch(/First scan/);
    expect(changeSummary(changes)).toBe(
      "Since the last scan: 1 new live subdomain, 1 new issue, 1 issue not seen this time.",
    );
    expect(changeSummary({ ...changes, newSubdomains: [], newFindings: [], notSeenFindings: [] })).toBe(
      "No changes since the last scan.",
    );
    expect(changeSummary({ ...changes, notCompared: ["javascript"], sameScanner: false })).toMatch(
      /Not compared: javascript.*scanner changed/,
    );
  });

  it("names issues and durations readably", () => {
    expect(describeFingerprint("takeover:old.example.com")).toBe("Takeover risk on old.example.com");
    expect(describeFingerprint("key:example.com:Stripe key:sk_live_…abcd")).toBe("Stripe key sk_live_…abcd");
    expect(describeFingerprint("email:example.com:dmarc-missing")).toBe("No DMARC record on example.com");
    expect(describeFingerprint("email:example.com:something-new")).toBe("Email spoofing risk on example.com");
    expect(describeFingerprint("file:www.example.com/.git/HEAD")).toBe("Exposed file www.example.com/.git/HEAD");
    expect(describeFingerprint("tls:www.example.com:cert-expiring")).toBe(
      "TLS certificate expiring soon on www.example.com",
    );
    expect(describeFingerprint("tls:www.example.com:cert-new")).toBe("TLS certificate issue on www.example.com");
    expect(describeFingerprint("cve:www.example.com:jquery@3.4.1")).toBe(
      "Possibly vulnerable jquery 3.4.1 on www.example.com",
    );
    expect(formatDuration(850)).toBe("850 ms");
    expect(formatDuration(8400)).toBe("8.4 s");
  });

  it("lists runs and flags incomplete ones", () => {
    const client = new QueryClient();
    client.setQueryData([SCANS], { scans: [run] });
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <ScanHistory scope="personal" />
      </QueryClientProvider>,
    );
    expect(html).toContain("example.com");
    expect(html).toContain("Incomplete: javascript");
    expect(html).toContain("5 live of 12");
  });
});
