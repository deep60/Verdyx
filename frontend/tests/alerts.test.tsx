import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AlertsPanel } from "@/components/alerts-panel";
import { toDashboardTab } from "@/lib/dashboard";
import {
  ALERTS,
  ALERT_EMAIL,
  ALERT_RULES,
  emailBlocker,
  emailSummary,
  hourLabel,
  type EmailResponse,
  alertHeadline,
  alertsUrl,
  itemName,
  rulesSummary,
  rulesUrl,
  type Alert,
  type AlertRules,
} from "@/lib/alerts";

const alert: Alert = {
  id: "al1",
  teamId: null,
  teamName: null,
  assetId: "a1",
  scanId: "s1",
  domain: "example.com",
  newSubdomains: ["new.example.com"],
  findings: [
    { id: "f1", fingerprint: "takeover:new.example.com", title: "Takeover risk on new.example.com", severity: "high", reason: "new" },
    { id: "f2", fingerprint: "key:example.com:Stripe key:sk_live_…abcd", title: "", severity: "critical", reason: "reopened" },
  ],
  notCompared: ["javascript"],
  topSeverity: "critical",
  read: false,
  readAt: null,
  createdAt: "2026-12-01T10:00:00Z",
};

const defaults: AlertRules = {
  newSubdomains: true,
  newIssues: true,
  reopened: true,
  minSeverity: "info",
  newThirdParties: false,
};

function render(data: [unknown[], unknown][]) {
  const client = new QueryClient();
  client.setQueryData(["/api/orgs"], []);
  for (const [key, value] of data) client.setQueryData(key, value);
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <AlertsPanel />
    </QueryClientProvider>,
  );
}

describe("alerts", () => {
  it("is a dashboard tab", () => {
    expect(toDashboardTab("#alerts")).toBe("alerts");
  });

  it("builds URLs per scope", () => {
    expect(alertsUrl("personal")).toBe(ALERTS);
    expect(alertsUrl("t 1")).toBe(`${ALERTS}?teamId=t%201`);
    expect(rulesUrl("personal")).toBe(ALERT_RULES);
  });

  it("says what an alert is about", () => {
    expect(alertHeadline(alert)).toBe("1 new issue, 1 reopened issue, 1 new live subdomain");
    expect(alertHeadline({ newSubdomains: ["a", "b"], findings: [] })).toBe("2 new live subdomains");
    const third = {
      kind: "external_host" as const,
      name: "evil.example.net",
      label: "evil.example.net",
      type: "loads_script_from" as const,
      via: "www.example.com",
    };
    expect(alertHeadline({ newSubdomains: [], findings: [], newThirdParties: [third] })).toBe("1 new third party");
    expect(itemName(alert.findings[1])).toBe("Stripe key sk_live_…abcd");
  });

  it("says what the rules mean", () => {
    expect(rulesSummary(defaults)).toBe("Alerts on new issues, reopened issues, new live subdomains.");
    expect(rulesSummary({ ...defaults, newSubdomains: false, minSeverity: "high" })).toBe(
      "Alerts on new issues, reopened issues. Issues alert only at high severity or above.",
    );
    expect(rulesSummary({ ...defaults, newIssues: false, reopened: false, minSeverity: "high" })).toBe(
      "Alerts on new live subdomains.",
    );
    expect(rulesSummary({ ...defaults, newSubdomains: false, newIssues: false, reopened: false })).toMatch(
      /Nothing alerts/,
    );
    expect(rulesSummary({ ...defaults, newThirdParties: true })).toBe(
      "Alerts on new issues, reopened issues, new live subdomains, new third parties.",
    );
  });

  it("lists alerts with unread ones marked, and the rules", () => {
    const html = render([
      [[ALERTS], { alerts: [alert, { ...alert, id: "al2", read: true, topSeverity: null }], unread: 1, yourRole: "owner" }],
      [[ALERT_RULES], { rules: defaults, canEdit: true, severities: ["info", "low", "medium", "high", "critical"] }],
    ]);
    expect(html.match(/data-testid="alert-row"/g)).toHaveLength(2);
    expect(html.match(/aria-label="Unread"/g)).toHaveLength(1);
    expect(html).toContain("1 unread");
    expect(html).toContain("Mark all read");
    expect(html).toContain('data-testid="alert-rules"');
    expect(html).toContain("Save rules");
  });

  it("doesn't let a team member who can't edit save rules", () => {
    const html = render([
      [[ALERTS], { alerts: [], unread: 0, yourRole: "member" }],
      [[ALERT_RULES], { rules: defaults, canEdit: false, severities: [] }],
    ]);
    expect(html).not.toContain("Save rules");
    expect(html).toContain("Only team owners and admins can change the rules.");
    expect(html).toContain("No alerts yet");
  });

  it("says when and whether alert email is sent", () => {
    const base = { mode: "daily" as const, digestHour: 8, quietStart: null, quietEnd: null, timezone: "Europe/Berlin" };
    expect(hourLabel(7)).toBe("07:00");
    expect(emailSummary(base)).toBe("One email a day at 08:00 (Europe/Berlin) with the alerts still unread.");
    expect(emailSummary({ ...base, mode: "instant" })).toBe("An email as alerts arrive.");
    expect(emailSummary({ ...base, mode: "instant", quietStart: 22, quietEnd: 7 })).toBe(
      "An email as alerts arrive, except 22:00 to 07:00 (Europe/Berlin), when they wait and go out together.",
    );
    expect(emailSummary({ ...base, mode: "off" })).toBe("No alert emails.");

    const ok = { emailAvailable: true, address: "me@example.com", addressVerified: true };
    expect(emailBlocker(ok)).toBeNull();
    expect(emailBlocker({ ...ok, emailAvailable: false })).toMatch(/isn't set up on this server/);
    expect(emailBlocker({ ...ok, addressVerified: false })).toMatch(/Verify me@example.com first/);
  });

  it("shows the email settings and why email can't arrive", () => {
    const email: EmailResponse = {
      settings: { mode: "daily", digestHour: 8, quietStart: null, quietEnd: null, timezone: "UTC" },
      address: "me@example.com",
      addressVerified: false,
      emailAvailable: true,
      lastSentAt: null,
      lastError: null,
    };
    const html = render([
      [[ALERTS], { alerts: [], unread: 0, yourRole: "owner" }],
      [[ALERT_RULES], { rules: defaults, canEdit: true, severities: [] }],
      [[ALERT_EMAIL], email],
    ]);
    expect(html).toContain('data-testid="alert-email"');
    expect(html).toContain("Verify me@example.com first");
    expect(html).toContain('aria-label="Digest hour"');
    expect(html).toContain("Save email settings");
  });
});
