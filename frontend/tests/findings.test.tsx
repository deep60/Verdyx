import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { FindingsPanel } from "@/components/findings-panel";
import { toDashboardTab } from "@/lib/dashboard";
import {
  FINDINGS,
  actionsFor,
  canRetest,
  eventLabel,
  groupCount,
  scanSummary,
  unconfirmedLabel,
  type Finding,
  type FindingStatus,
} from "@/lib/findings";

const ALL: FindingStatus[] = ["new", "confirmed", "fixed", "resolved", "false_positive", "accepted_risk", "reopened"];

const finding: Finding = {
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
  evidence: { detail: "gone" },
  firstSeen: "2026-12-01T10:00:00Z",
  lastSeen: "2026-12-01T10:00:00Z",
  lastCheckedAt: null,
  lastCheckResult: null,
};

describe("findings", () => {
  it("never offers to resolve a finding by hand", () => {
    for (const s of ALL) {
      for (const role of ["owner", "admin", "member"]) {
        expect(actionsFor(s, role).map((a) => a.to)).not.toContain("resolved");
      }
    }
  });

  it("asks for a reason to close without a fix, and only managers accept risk", () => {
    const member = actionsFor("new", "member");
    expect(member.find((a) => a.to === "false_positive")?.needsNote).toBe(true);
    expect(member.map((a) => a.to)).not.toContain("accepted_risk");
    expect(actionsFor("new", "admin").find((a) => a.to === "accepted_risk")?.needsNote).toBe(true);
    expect(actionsFor("new", "viewer")).toEqual([]);
    expect(canRetest("viewer")).toBe(false);
    expect(actionsFor("resolved", "member").map((a) => a.to)).toEqual(["reopened"]);
    expect(actionsFor("confirmed", "member").map((a) => a.to)).not.toContain("confirmed");
  });

  it("never shows a version match as confirmed", () => {
    expect(unconfirmedLabel({ kind: "vulnerable_component", confidence: "version-match" })).toBe(
      "Unconfirmed: library version match",
    );
    expect(unconfirmedLabel({ kind: "vulnerable_component", confidence: "banner-match" })).toBe(
      "Unconfirmed: server version match",
    );
    expect(unconfirmedLabel({ kind: "exposed_file", confidence: "confirmed" })).toBeNull();
  });

  it("doesn't call an unfinished scan clean", () => {
    const empty = { rootDomain: "example.com", detected: 0, new: 0, seenAgain: 0, reopened: 0 };
    expect(scanSummary({ ...empty, incomplete: ["javascript"] })).toMatch(/isn't a clean result/);
    expect(scanSummary({ ...empty, incomplete: [] })).toMatch(/No takeover risks/);
    expect(scanSummary({ ...empty, detected: 3, new: 1, seenAgain: 2, incomplete: [] })).toBe(
      "3 on example.com: 1 new, 2 already tracked.",
    );
  });

  it("describes history and counts groups", () => {
    expect(
      eventLabel({ kind: "retest", by: "person", from: "fixed", to: "resolved", note: "Gone.", evidence: null, at: "" }),
    ).toBe("Retested: Gone. Now Resolved.");
    expect(
      eventLabel({ kind: "retest", by: "person", from: "new", to: null, note: "Still there.", evidence: null, at: "" }),
    ).toBe("Retested: Still there.");
    expect(groupCount({ new: 2, reopened: 1, fixed: 4 }, ["new", "confirmed", "reopened"])).toBe(3);
    expect(toDashboardTab("#findings")).toBe("findings");
  });

  it("lists open findings with their severity and status", () => {
    const client = new QueryClient();
    client.setQueryData([FINDINGS], { findings: [finding], counts: { new: 1 } });
    client.setQueryData(["/api/orgs"], []);
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <FindingsPanel />
      </QueryClientProvider>,
    );
    expect(html).toContain("Possible subdomain takeover of old.example.com");
    expect(html).toContain("high");
    expect(html).toContain("New");
    expect(html).toContain("Waiting for retest");
  });
});
