import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { LockedTeam, RequireDetails } from "@/components/team-two-factor";
import { DeleteTeamDetails, TeamPanel } from "@/pages/teams";
import {
  assignableRoles,
  canEditMember,
  canManage,
  canScan,
  confirmsName,
  inviteLink,
  openTeams,
  serverMessage,
  type TeamDetail,
} from "@/lib/teams";

const team: TeamDetail = {
  id: "t1",
  name: "Blue Team",
  role: "admin",
  createdAt: "2026-11-17T10:00:00Z",
  members: [
    { userId: "u1", role: "owner", joinedAt: "2026-11-17T10:00:00Z", username: "ana", email: "ana@example.com", isYou: false },
    { userId: "u2", role: "admin", joinedAt: "2026-11-17T11:00:00Z", username: "ben", email: "ben@example.com", isYou: true },
    { userId: "u3", role: "viewer", joinedAt: "2026-11-17T12:00:00Z", username: "cy", email: "cy@example.com", isYou: false },
  ],
  invitations: [
    { id: "i1", email: "dee@example.com", role: "member", createdAt: "2026-11-17T12:00:00Z", expiresAt: "2026-11-24T12:00:00Z", expired: false },
  ],
};

function render(detail: TeamDetail, scans: unknown[] = []) {
  const client = new QueryClient();
  client.setQueryData([`/api/orgs/${detail.id}`], detail);
  client.setQueryData([`/api/submissions?organization=${detail.id}&limit=50`], scans);
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <TeamPanel teamId={detail.id} onGone={() => {}} />
    </QueryClientProvider>,
  );
}

describe("team rules", () => {
  it("mirror the server's roles", () => {
    expect(canManage("owner") && canManage("admin")).toBe(true);
    expect(canManage("member") || canManage("viewer")).toBe(false);
    expect(canScan("member")).toBe(true);
    expect(canScan("viewer")).toBe(false);
    expect(assignableRoles("owner")).toContain("owner");
    expect(assignableRoles("admin")).not.toContain("owner");
    expect(assignableRoles("member")).toEqual([]);
    expect(canEditMember("admin", "owner")).toBe(false);
    expect(canEditMember("admin", "member")).toBe(true);
    expect(canEditMember("owner", "owner")).toBe(true);
    expect(canEditMember("viewer", "viewer")).toBe(false);
  });

  it("builds invitation links and reads server errors", () => {
    expect(inviteLink("inv_abc", "https://verdyx.dev")).toBe("https://verdyx.dev/teams?invite=inv_abc");
    expect(serverMessage(new Error('409: {"error":"they\'re already in this team","status":409}'), "x")).toBe(
      "They're already in this team.",
    );
    expect(serverMessage(new Error("500: Internal Server Error"), "fallback")).toBe("fallback");
    expect(serverMessage("nope", "fallback")).toBe("fallback");
  });
});

describe("deleting a team", () => {
  const details = (preview?: { scans: number; bountyScans: number }) =>
    renderToStaticMarkup(<DeleteTeamDetails team={{ ...team, role: "owner" }} preview={preview} />);

  it("says what goes, what stays, and offers the export first", () => {
    const html = details({ scans: 1234, bountyScans: 1 });
    expect(html).toContain("1,234 scans");
    expect(html).toContain("1 scan with a bounty is kept");
    expect(html).toContain("can&#x27;t be undone");
    expect(html).toContain("Download team data");
    expect(details({ scans: 1, bountyScans: 0 })).toContain("its 1 scan,");
    expect(details({ scans: 1, bountyScans: 0 })).not.toContain("bounty");
    expect(details()).toContain("all its scans");
  });

  it("needs the team's exact name", () => {
    expect(confirmsName(" Blue Team ", "Blue Team")).toBe(true);
    for (const typed of ["", "blue team", "Blue"]) expect(confirmsName(typed, "Blue Team")).toBe(false);
  });
});

describe("team panel", () => {
  it("shows an admin the team, its tabs and the key tab", () => {
    const html = render(team);
    expect(html).toContain("Blue Team");
    expect(html).toContain("3 members");
    expect(html).toContain("API keys");
    expect(html).toContain("Scans");
    expect(html).toContain("No scans yet");
  });

  it("hides team keys from members and viewers", () => {
    const html = render({ ...team, role: "viewer" });
    expect(html).not.toContain("API keys");
    expect(html).toContain("See the team&#x27;s scans");
  });

  it("lists team scans with who uploaded them", () => {
    const html = render(team, [
      { id: "s1", originalFilename: "invoice.docm", submitterId: "u1", analysisStatus: "completed", isMalicious: true, createdAt: "2026-11-17T13:00:00Z" },
      { id: "s2", url: "https://example.com", submitterId: "gone", analysisStatus: "pending", createdAt: "2026-11-17T14:00:00Z" },
    ]);
    expect(html).toContain("invoice.docm");
    expect(html).toContain("/analysis/s1");
    expect(html).toContain("malicious · completed · ana");
    expect(html).toContain("former member");
  });
});

describe("teams that require two-factor", () => {
  const some = {
    ...team,
    members: team.members.map((m) => ({ ...m, twoFactor: m.username !== "cy" })),
  };

  it("keeps locked teams out of the pickers", () => {
    const row = { name: "x", role: "member" as const, memberCount: 1 };
    expect(openTeams([{ id: "a", ...row, locked: true }, { id: "b", ...row, locked: false }, { id: "c", ...row }]).map((t) => t.id)).toEqual(["b", "c"]);
  });

  it("names who will be locked out before turning it on", () => {
    const html = renderToStaticMarkup(<RequireDetails team={some} />);
    expect(html).toContain("1 person doesn&#x27;t have it yet");
    expect(html).toContain("cy");
    expect(html).not.toContain("ana");
    const all = { ...some, members: some.members.map((m) => ({ ...m, twoFactor: true })) };
    expect(renderToStaticMarkup(<RequireDetails team={all} />)).toContain("Everyone in the team already has it");
  });

  it("says how to open a locked team, and offers SSO only if the team has it", () => {
    const show = (sso: boolean) =>
      renderToStaticMarkup(
        <QueryClientProvider client={new QueryClient()}>
          <LockedTeam team={{ id: "t1", name: "Blue Team", role: "member", memberCount: 3, locked: true, sso }} userId="u2" onGone={() => {}} />
        </QueryClientProvider>,
      );
    expect(show(false)).toContain("Blue Team requires two-factor sign-in");
    expect(show(false)).toContain('href="/profile#account"');
    expect(show(false)).toContain("Leave team");
    expect(show(false)).not.toContain("Sign in with SSO");
    expect(show(true)).toContain("Sign in with SSO");
  });
});
