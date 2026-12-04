import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { GithubIssuesCard } from "@/components/github-issues-card";
import { connectionSummary, githubUrl, parseRepo, type GithubConnection, type GithubResponse } from "@/lib/github";

const connection: GithubConnection = {
  repo: "acme/web",
  repoUrl: "https://github.com/acme/web",
  minSeverity: "high",
  enabled: true,
  lastSyncAt: "2026-12-04T09:00:00Z",
  lastError: null,
  openIssues: 3,
};

function render(scope: string, data: GithubResponse) {
  const client = new QueryClient();
  client.setQueryData([githubUrl(scope)], data);
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <GithubIssuesCard scope={scope} />
    </QueryClientProvider>,
  );
}

describe("github issues", () => {
  it("builds the URL per scope", () => {
    expect(githubUrl("personal")).toBe("/api/integrations/github");
    expect(githubUrl("t 1")).toBe("/api/integrations/github?teamId=t%201");
  });

  it("reads a repository the way people paste it", () => {
    expect(parseRepo("acme/web")).toBe("acme/web");
    expect(parseRepo(" https://github.com/acme/web.git/ ")).toBe("acme/web");
    expect(parseRepo("github.com/acme/web")).toBe("acme/web");
    for (const bad of ["", "acme", "acme/", "a/b/c", "a_b/c", "acme/..", "acme/we b"]) {
      expect(parseRepo(bad), bad).toBeNull();
    }
  });

  it("says what the connection is doing", () => {
    expect(connectionSummary(connection)).toBe("3 open issues from Verdyx.");
    expect(connectionSummary({ ...connection, openIssues: 1 })).toBe("1 open issue from Verdyx.");
    expect(connectionSummary({ ...connection, lastError: "rate limited" })).toBe(
      "3 open issues from Verdyx. Last sync failed: rate limited",
    );
    expect(connectionSummary({ ...connection, enabled: false, lastError: "GitHub refused the token." })).toBe(
      "Off: GitHub refused the token.",
    );
  });

  it("asks for a repository and token when not connected", () => {
    const html = render("personal", { connection: null, canEdit: true, severities: [] });
    expect(html).toContain('data-testid="github-issues"');
    expect(html).toContain("Fine-grained access token");
    expect(html).toContain("Issues: Read and write");
    expect(html).toContain(">Connect<");
    expect(html).not.toContain("Disconnect");
  });

  it("shows a connection without ever showing its token", () => {
    const html = render("t1", { connection, canEdit: true, severities: [] });
    expect(html).toContain('href="https://github.com/acme/web"');
    expect(html).toContain("3 open issues from Verdyx.");
    expect(html).toContain("Replace access token");
    expect(html).toContain("Disconnect");
  });

  it("is read-only for members who can't manage it", () => {
    const html = render("t1", { connection, canEdit: false, severities: [] });
    expect(html).toContain("Only team owners and admins can change this.");
    expect(html).not.toContain("<input");
  });
});
