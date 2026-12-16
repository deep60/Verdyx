import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { WebhooksManager } from "@/components/webhooks-manager";

const at = "2026-11-27T10:00:00Z";

describe("webhooks manager", () => {
  it("offers the three destinations and lists each with what it sends to", () => {
    const client = new QueryClient();
    client.setQueryData(["/api/webhooks"], {
      total: 3,
      webhooks: [
        { id: "w1", url: "https://soc.example.com/hook", events: ["*"], secret: "whsec_abcdef1234567890", is_active: true, created_at: at, kind: "webhook", config: {} },
        { id: "w2", url: "https://splunk.example.com:8088", events: ["*"], secret: "whsec_zzzzzzzzzzzzzzzzzz", is_active: true, created_at: at, kind: "splunk", config: { index: "sec", sourcetype: "verdyx:event" }, has_credential: true },
        { id: "w3", url: "https://x.eastus-1.ingest.monitor.azure.com", events: ["*"], is_active: true, created_at: at, kind: "sentinel", config: { streamName: "Custom-VerdyxEvents_CL" }, has_credential: false },
      ],
    });
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <WebhooksManager />
      </QueryClientProvider>,
    );
    for (const k of ["webhook", "splunk", "sentinel"]) expect(html).toContain(`data-testid="destination-${k}"`);
    expect(html).toContain("Destinations (3)");
    expect(html).toContain("Webhook · signed JSON");
    expect(html).toContain("Splunk HEC · index sec · verdyx:event");
    expect(html).toContain("Microsoft Sentinel · Custom-VerdyxEvents_CL · credential missing");
    // The signing key is only offered where it's used: plain webhooks.
    expect(html).toContain("whsec_abcdef12");
    expect(html).not.toContain("whsec_zzzzzzzz");
  });

  it("offers Slack and Teams and marks team channels", () => {
    const client = new QueryClient();
    client.setQueryData(["/api/webhooks"], {
      total: 2,
      webhooks: [
        { id: "s1", url: "https://hooks.slack.com/services/…", events: ["*"], secret: null, is_active: true, created_at: at, kind: "slack", config: {}, has_credential: true, organization_id: "t1" },
        { id: "s2", url: "https://prod-1.westus.logic.azure.com/workflows/…", events: ["*"], secret: null, is_active: true, created_at: at, kind: "teams", config: {}, has_credential: true, organization_id: null },
      ],
    });
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <WebhooksManager />
      </QueryClientProvider>,
    );
    for (const k of ["slack", "teams"]) expect(html).toContain(`data-testid="destination-${k}"`);
    expect(html).toContain('data-testid="team-badge-s1"');
    expect(html).not.toContain('data-testid="team-badge-s2"');
    expect(html).toContain("Slack · bad news only");
    expect(html).not.toContain("credential missing");
  });

  it("shows Test and Delete only where the person can use them", () => {
    const client = new QueryClient();
    client.setQueryData(["/api/orgs"], [
      { id: "admin-team", name: "Sec", role: "admin", memberCount: 3 },
      { id: "member-team", name: "Eng", role: "member", memberCount: 9 },
    ]);
    client.setQueryData(["/api/webhooks"], {
      total: 3,
      webhooks: [
        { id: "own", url: "https://hooks.slack.com/services/…", events: ["*"], is_active: true, created_at: at, kind: "slack", config: {}, has_credential: true, organization_id: null },
        { id: "adm", url: "https://hooks.slack.com/services/…", events: ["*"], is_active: true, created_at: at, kind: "slack", config: {}, has_credential: true, organization_id: "admin-team" },
        { id: "mem", url: "https://hooks.slack.com/services/…", events: ["*"], is_active: true, created_at: at, kind: "slack", config: {}, has_credential: true, organization_id: "member-team" },
      ],
    });
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <WebhooksManager />
      </QueryClientProvider>,
    );
    for (const id of ["own", "adm"]) {
      expect(html).toContain(`data-testid="button-test-webhook-${id}"`);
      expect(html).toContain(`data-testid="button-delete-webhook-${id}"`);
    }
    expect(html).not.toContain('data-testid="button-test-webhook-mem"');
    expect(html).not.toContain('data-testid="button-delete-webhook-mem"');
    // Members can still read the delivery log.
    expect(html).toContain('data-testid="button-logs-webhook-mem"');
  });

  it("lets an admin pick a team and the audit log for a plain webhook", () => {
    const client = new QueryClient();
    client.setQueryData(["/api/orgs"], [{ id: "admin-team", name: "Sec", role: "admin", memberCount: 3 }]);
    client.setQueryData(["/api/webhooks"], { total: 0, webhooks: [] });
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <WebhooksManager />
      </QueryClientProvider>,
    );
    expect(html).toContain('data-testid="select-destination-team"');
    expect(html).toContain("audit.event");
  });
});
