/**
 * The GitHub Issues connection: findings become issues in one repository,
 * closed when a retest proves the fix. Matches `handlers::github` in the
 * gateway; see docs/design/github-issues.md.
 */

import type { Severity } from "@/lib/alerts";

export const GITHUB = "/api/integrations/github";

export const TOKEN_HELP_URL =
  "https://github.com/settings/personal-access-tokens/new";

export interface GithubConnection {
  repo: string;
  repoUrl: string;
  minSeverity: Severity;
  enabled: boolean;
  lastSyncAt: string | null;
  lastError: string | null;
  openIssues: number;
}

export interface GithubResponse {
  connection: GithubConnection | null;
  canEdit: boolean;
  severities: Severity[];
}

export function githubUrl(scope: string): string {
  return scope === "personal" ? GITHUB : `${GITHUB}?teamId=${encodeURIComponent(scope)}`;
}

/** `owner/name` from what someone typed or pasted, or null. */
export function parseRepo(raw: string): string | null {
  let r = raw.trim();
  for (const prefix of ["https://", "http://", "github.com/"]) {
    if (r.startsWith(prefix)) r = r.slice(prefix.length);
  }
  r = r.replace(/^\/+|\/+$/g, "").replace(/\.git$/, "");
  const m = /^([A-Za-z0-9-]{1,39})\/([A-Za-z0-9_.-]{1,100})$/.exec(r);
  if (!m || m[2] === "." || m[2] === "..") return null;
  return `${m[1]}/${m[2]}`;
}

/** One line on what the connection is doing. */
export function connectionSummary(c: GithubConnection): string {
  if (!c.enabled) return c.lastError ? `Off: ${c.lastError}` : "Off.";
  const open = `${c.openIssues} open issue${c.openIssues === 1 ? "" : "s"} from Verdyx`;
  return c.lastError ? `${open}. Last sync failed: ${c.lastError}` : `${open}.`;
}
