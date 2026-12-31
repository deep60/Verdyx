import { afterEach, describe, expect, it, vi } from "vitest";
import { downloadFromApi } from "@/components/download-button";
import { installDirectApi } from "@/lib/api-origin";

const nativeFetch = window.fetch;

describe("downloading from the API", () => {
  afterEach(() => {
    window.fetch = nativeFetch;
    vi.restoreAllMocks();
  });

  function serve(res: Response) {
    const native = vi.fn(async (..._: unknown[]) => res);
    window.fetch = native as unknown as typeof window.fetch;
    installDirectApi("");
    const saved: string[] = [];
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:x");
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      saved.push(this.download);
    });
    return { native, saved };
  }

  it("sends the header the session needs, and saves the file", async () => {
    const { native, saved } = serve(new Response("{}"));
    await downloadFromApi("/api/orgs/t1/export", "team.json");
    const [, init] = native.mock.calls[0] as [string, RequestInit];
    expect(new Headers(init.headers).get("X-Verdyx-Client")).toBe("web");
    expect(saved).toEqual(["team.json"]);
  });

  it("saves nothing when refused or cut off", async () => {
    const refused = serve(new Response('{"error":"no"}', { status: 403 }));
    await expect(downloadFromApi("/api/orgs/t1/export", "team.json")).rejects.toThrow("403");
    expect(refused.saved).toEqual([]);
    const body = new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode('{"scans":['));
        c.error(new Error("cut off"));
      },
    });
    const cut = serve(new Response(body));
    await expect(downloadFromApi("/api/orgs/t1/export", "team.json")).rejects.toThrow();
    expect(cut.saved).toEqual([]);
  });
});
