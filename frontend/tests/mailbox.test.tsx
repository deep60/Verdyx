import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { TeamMailbox } from "@/components/team-mailbox";
import { describe as describeEvent } from "@/components/audit-log";
import { replyText, reportStatus, whoCanReport, type MailboxReport, type TeamMailboxData } from "@/lib/mailbox";

const report = (over: Partial<MailboxReport> = {}): MailboxReport => ({
  submissionId: "s1",
  reporter: "ada@acme.example",
  senderVerified: true,
  reply: "sent",
  receivedAt: "2026-12-28T10:00:00Z",
  name: "Invoice overdue.eml",
  status: "completed",
  verdict: "malicious",
  ...over,
});

const mailbox = (over: Partial<TeamMailboxData> = {}): TeamMailboxData => ({
  available: true,
  canReply: true,
  address: "report+acme-abcd2345@verdyx.dev",
  enabled: true,
  replies: true,
  domains: ["acme.example"],
  reports: [report()],
  ...over,
});

function page(data: TeamMailboxData, manager = true): string {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(["/api/orgs/t1/mailbox"], data);
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <TeamMailbox teamId="t1" teamName="Acme" manager={manager} />
    </QueryClientProvider>,
  );
}

describe("phishing mailbox", () => {
  it("says what each report came to", () => {
    expect(reportStatus(report())).toEqual({ text: "Malicious", tone: "danger" });
    expect(reportStatus(report({ verdict: "suspicious" }))).toEqual({ text: "Suspicious", tone: "warning" });
    expect(reportStatus(report({ verdict: "benign" }))).toEqual({ text: "Nothing found", tone: "ok" });
    expect(reportStatus(report({ status: "analyzing", verdict: null })).text).toBe("Scanning");
    expect(reportStatus(report({ status: "failed", verdict: null })).text).toBe("Couldn't scan it");
    expect(reportStatus(report({ verdict: null })).text).toBe("No verdict");
  });

  it("says whether the reporter was answered, and why not", () => {
    expect(replyText(report())).toBe("Reply sent");
    expect(replyText(report({ reply: "waiting" }))).toBe("Reply when it's done");
    expect(replyText(report({ reply: "failed" }))).toBe("Reply couldn't be delivered");
    expect(replyText(report({ reply: "none" }))).toBe("");
    expect(replyText(report({ reply: "none", senderVerified: false }))).toBe("No reply: sender not proven");
  });

  it("says who can report", () => {
    expect(whoCanReport([])).toMatch(/^Team members, from the address/);
    expect(whoCanReport(["acme.example"])).toMatch(/^Anyone at acme\.example, and team members/);
    expect(whoCanReport(["a.example", "b.example"])).toMatch(/a\.example or b\.example/);
  });

  it("shows managers the address, the switches and the reports", () => {
    const html = page(mailbox());
    expect(html).toContain("report+acme-abcd2345@verdyx.dev");
    expect(html).toContain("Invoice overdue");
    expect(html).toContain("/analysis/s1");
    expect(html).toContain("ada@acme.example");
    expect(html).toContain("New address");
    expect(html).toContain('role="switch"');
  });

  it("lets members read it but not change it", () => {
    const html = page(mailbox(), false);
    expect(html).toContain("report+acme-abcd2345@verdyx.dev");
    expect(html).toContain("ada@acme.example");
    expect(html).not.toContain('role="switch"');
    expect(html).not.toContain("New address");
  });

  it("explains when it's off, not set up, or can't reply", () => {
    const off = page(mailbox({ enabled: false, address: null, reports: [] }));
    expect(off).not.toContain("report+");
    expect(page(mailbox({ enabled: false }), false)).toContain("An owner or admin can turn it on");
    expect(page(mailbox({ available: false, enabled: false, address: null }))).toContain("isn&#x27;t set up");
    expect(page(mailbox({ canReply: false }))).toContain("can&#x27;t send email");
  });

  it("names its events in the audit log", () => {
    const event = (action: string, details = {}) =>
      describeEvent({ id: 1, occurredAt: "", action, via: "session", details } as never);
    expect(event("team.mailbox_changed", { enabled: true, replies: true })).toBe("Turned the phishing mailbox on");
    expect(event("team.mailbox_changed", { enabled: true, replies: false })).toBe(
      "Turned the phishing mailbox on, without replies",
    );
    expect(event("team.mailbox_changed", { enabled: false })).toBe("Turned the phishing mailbox off");
    expect(event("team.mailbox_rotated")).toBe("Changed the phishing mailbox's address");
    expect(event("scan.created", { type: "email", reportedBy: "ada@acme.example" })).toBe(
      "Scanned an email reported by ada@acme.example",
    );
  });
});
