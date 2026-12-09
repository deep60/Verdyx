import { describe, expect, it } from "vitest";
import {
  CHAT_NOTE,
  apiErrorMessage,
  createBody,
  destinationSummary,
  isChatKind,
  kindOf,
  missing,
  canManage,
  teamChoices,
  testRequest,
  type DestinationDraft,
} from "./destinations";

const draft = (over: Partial<DestinationDraft>): DestinationDraft => ({
  kind: "webhook",
  url: "https://soc.example.com/hook",
  description: "",
  events: ["analysis.completed"],
  credential: "",
  config: {},
  teamId: null,
  ...over,
});

describe("missing", () => {
  it("asks for what each destination needs", () => {
    expect(missing(draft({}))).toBeNull();
    expect(missing(draft({ url: " " }))).toBe("Enter the endpoint url");
    expect(missing(draft({ events: [] }))).toBe("Choose at least one event");
    expect(missing(draft({ kind: "splunk" }))).toBe("Enter the hec token");
    expect(missing(draft({ kind: "splunk", credential: "t" }))).toBeNull();
    expect(missing(draft({ kind: "sentinel", credential: "k" }))).toBe("Enter the tenant id");
    expect(
      missing(draft({ kind: "sentinel", credential: "k", config: { tenantId: "t", clientId: "c", dcrImmutableId: "d" } })),
    ).toBeNull();
  });
});

describe("createBody", () => {
  it("sends no credential or settings for a plain webhook", () => {
    expect(createBody(draft({ credential: "ignored", config: { index: "x" } }))).toEqual({
      kind: "webhook",
      url: "https://soc.example.com/hook",
      events: ["analysis.completed"],
      description: undefined,
    });
  });

  it("trims and drops empty optional settings", () => {
    expect(
      createBody(draft({ kind: "splunk", url: " https://s.example.com:8088 ", credential: " t ", config: { index: " sec ", sourcetype: "" } })),
    ).toEqual({
      kind: "splunk",
      url: "https://s.example.com:8088",
      events: ["analysis.completed"],
      description: undefined,
      credential: "t",
      config: { index: "sec" },
    });
  });
});

describe("display helpers", () => {
  it("reads the server's error", () => {
    expect(apiErrorMessage(new Error('400: {"error":"enter the HEC token"}'), "x")).toBe("Enter the HEC token");
    expect(apiErrorMessage(new Error("400: Bad Request"), "fallback")).toBe("fallback");
    expect(apiErrorMessage(new Error("Network down"), "fallback")).toBe("Network down");
    expect(apiErrorMessage("nope", "fallback")).toBe("fallback");
  });

  it("summarises destinations", () => {
    expect(kindOf(undefined)).toBe("webhook");
    expect(kindOf("syslog")).toBe("webhook");
    expect(destinationSummary("splunk", { index: "sec" })).toBe("Splunk HEC · index sec · verdyx:event");
    expect(destinationSummary("sentinel", {})).toBe("Microsoft Sentinel · Custom-VerdyxEvents_CL");
    expect(destinationSummary("webhook", null)).toBe("Webhook · signed JSON");
  });
});

describe("Slack and Teams", () => {
  it("are known kinds that need only the link", () => {
    expect(kindOf("slack")).toBe("slack");
    expect(kindOf("teams")).toBe("teams");
    expect(isChatKind("slack") && isChatKind("teams") && !isChatKind("splunk")).toBe(true);
    const slack = draft({ kind: "slack", url: "https://hooks.slack.com/services/T/B/x", events: ["*"] });
    expect(missing(slack)).toBeNull();
    expect(createBody(slack)).not.toHaveProperty("credential");
    expect(destinationSummary("slack", {})).toContain("bad news only");
    expect(destinationSummary("teams", {})).toContain("Microsoft Teams");
    expect(CHAT_NOTE).toBe(
      "Posts only malicious results, D or F app grades, live hunt matches and domain changes.",
    );
  });

  it("sends the team only when one is chosen", () => {
    const d = draft({ kind: "slack", url: "https://hooks.slack.com/services/T/B/x", teamId: "t1" });
    expect(createBody(d)).toMatchObject({ team_id: "t1" });
    expect(createBody({ ...d, teamId: null })).not.toHaveProperty("team_id");
  });

  it("offers only teams the person can manage", () => {
    const teams = [
      { id: "a", name: "Owners", role: "owner" as const, memberCount: 2 },
      { id: "b", name: "Admins", role: "admin" as const, memberCount: 2 },
      { id: "c", name: "Members", role: "member" as const, memberCount: 2 },
      { id: "d", name: "Viewers", role: "viewer" as const, memberCount: 2 },
    ];
    expect(teamChoices(teams).map((t) => t.id)).toEqual(["a", "b"]);
    expect(teamChoices(undefined)).toEqual([]);
  });

  it("tests chat channels with the plain test message", () => {
    expect(testRequest("slack")).toEqual({ event_type: "webhook.test" });
    expect(testRequest("teams")).toEqual({ event_type: "webhook.test" });
    const plain = testRequest("webhook");
    expect(plain.event_type).toBe("analysis.completed");
    expect(plain.sample_payload).toMatchObject({ target: "invoice.exe", isMalicious: true });
  });
});

describe("canManage", () => {
  const teams = [
    { id: "a", name: "Mine", role: "admin" as const, memberCount: 2 },
    { id: "m", name: "Theirs", role: "member" as const, memberCount: 2 },
  ];
  it("lets owners and admins manage a team channel, and anyone their own", () => {
    expect(canManage(null, teams)).toBe(true);
    expect(canManage(undefined, undefined)).toBe(true);
    expect(canManage("a", teams)).toBe(true);
    expect(canManage("m", teams)).toBe(false);
    // Teams not loaded yet, or a team the person left: hidden, not offered.
    expect(canManage("a", undefined)).toBe(false);
    expect(canManage("gone", teams)).toBe(false);
  });
});
