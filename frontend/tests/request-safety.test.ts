import { afterEach, describe, expect, it, vi } from "vitest";
import { apiRequest, isApiPath } from "../client/src/lib/queryClient";
import { teamPlanPath } from "../client/src/lib/admin";
import { logSafe } from "../server/log-safe";

describe("logSafe", () => {
  it("can't start a new log line", () => {
    const forged = "/api/x\n127.0.0.1 POST /admin 200\r\nok";
    const out = logSafe(forged);
    expect(out).not.toMatch(/[\r\n]/);
    expect(out).toBe("/api/x\\n127.0.0.1 POST /admin 200\\r\\nok");
  });

  it("escapes other control characters and line separators", () => {
    expect(logSafe("a\u001b[31mred\u2028b")).toBe("a\\u001b[31mred\\u2028b");
  });

  it("leaves ordinary text alone and cuts long text", () => {
    expect(logSafe("GET /api/v1/health?x=1 → ok")).toBe("GET /api/v1/health?x=1 → ok");
    expect(logSafe("a".repeat(600))).toHaveLength(501);
  });
});

describe("isApiPath", () => {
  it.each(["/api/assets", "/api/findings/scan", "/api/stats?range=24h", "/api"])("allows %s", (url) => {
    expect(isApiPath(url)).toBe(true);
  });

  it.each([
    "https://evil.example/api/x",
    "//evil.example/api/x",
    "/\\evil.example/api/x",
    "/api\\..\\x",
    "/apiary",
    "api/assets",
    "/dashboard",
    "/api/x\n",
  ])("refuses %s", (url) => {
    expect(isApiPath(url)).toBe(false);
  });
});

describe("apiRequest", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("never sends the session to another site", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    await expect(apiRequest("POST", "https://evil.example/steal", { a: 1 })).rejects.toThrow(/Refusing/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sends API paths as before", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await apiRequest("GET", "/api/assets");
    expect(fetchMock).toHaveBeenCalledWith("/api/assets", expect.objectContaining({ credentials: "include" }));
  });
});

describe("teamPlanPath", () => {
  it("keeps a team id from the address bar inside the plan path", () => {
    expect(teamPlanPath("t1")).toBe("/api/admin/teams/t1/plan");
    expect(teamPlanPath("../../users/me")).toBe("/api/admin/teams/..%2F..%2Fusers%2Fme/plan");
  });
});
