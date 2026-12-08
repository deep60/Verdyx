import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalUrl, pageTitle } from "@/lib/seo";

const root = resolve(__dirname, "..");
const read = (p: string) => readFileSync(resolve(root, p), "utf8");

describe("SEO helpers", () => {
  it("appends the brand once", () => {
    expect(pageTitle("Pricing")).toBe("Pricing | Verdyx");
    expect(pageTitle("Verdyx — Malware verdicts you can audit")).toBe(
      "Verdyx — Malware verdicts you can audit",
    );
    expect(pageTitle("Teams — Verdyx")).toBe("Teams — Verdyx");
  });

  it("builds clean canonical URLs", () => {
    expect(canonicalUrl("/")).toBe("https://verdyx.dev/");
    expect(canonicalUrl("")).toBe("https://verdyx.dev/");
    expect(canonicalUrl("/pricing/")).toBe("https://verdyx.dev/pricing");
    expect(canonicalUrl("/api?tab=keys#top")).toBe("https://verdyx.dev/api");
  });
});

describe("static SEO files", () => {
  const html = read("client/index.html");

  it("index.html has a title, description, share image and valid JSON-LD", () => {
    expect(html).toMatch(/<title[^>]*>[^<]*Verdyx[^<]*<\/title>/);
    expect(html).toMatch(/<meta[^>]*name="description"/);
    expect(html).toContain('content="https://verdyx.dev/og-image.png"');
    const ld = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)?.[1];
    expect(ld).toBeTruthy();
    const data = JSON.parse(ld!);
    const types = data["@graph"].map((n: { "@type": string }) => n["@type"]);
    expect(types).toContain("Organization");
    expect(types).toContain("WebSite");
  });

  it("robots.txt points at the sitemap and keeps the API out", () => {
    const robots = read("client/public/robots.txt");
    expect(robots).toContain("Sitemap: https://verdyx.dev/sitemap.xml");
    expect(robots).toMatch(/^Disallow: \/api\/$/m);
    expect(robots).not.toMatch(/^Disallow: \/$/m);
  });
});

describe("site security files", () => {
  it("sends HSTS on every page", () => {
    const headers = read("client/public/_headers");
    expect(headers).toMatch(/^\/\*$/m);
    expect(headers).toMatch(/^\s+Strict-Transport-Security: max-age=(\d+); includeSubDomains$/m);
    const maxAge = Number(headers.match(/max-age=(\d+)/)![1]);
    expect(maxAge).toBeGreaterThanOrEqual(31536000);
  });

  it("publishes a security.txt that hasn't expired", () => {
    const txt = read("client/public/.well-known/security.txt");
    expect(txt).toMatch(/^Contact: https:\/\//m);
    expect(txt).toMatch(/^Canonical: https:\/\/verdyx\.dev\/\.well-known\/security\.txt$/m);
    const expires = new Date(txt.match(/^Expires: (\S+)$/m)![1]);
    // RFC 9116: Expires must be in the future, and less than a year out is recommended.
    expect(expires.getTime()).toBeGreaterThan(Date.now());
  });
});

describe("prerendered pages", () => {
  const robots = read("client/public/robots.txt");
  const disallowed = [...robots.matchAll(/^Disallow: (\S+)$/gm)].map((m) => m[1]);

  it("prerenders the homepage, sign-up and sign-in, and keeps sign-in out of search", async () => {
    const { renderAllPages } = await import("@/legal-prerender");
    const pages = renderAllPages();
    const home = pages.find((p) => p.path === "");
    expect(home?.html).toContain("<h1");
    expect(home?.html).toContain("A malware verdict you can audit");
    expect(pages.find((p) => p.path === "register")?.noindex).toBeFalsy();
    expect(pages.find((p) => p.path === "login")?.noindex).toBe(true);
  });

  it("every public page with shared metadata is prerendered, and none is blocked by robots.txt", async () => {
    const meta = await import("@/lib/page-meta");
    const { renderAllPages } = await import("@/legal-prerender");
    const paths = renderAllPages().map((p) => `/${p.path}`);
    for (const page of Object.values(meta)) {
      if (typeof page === "object" && page && "path" in page) {
        expect(paths).toContain(page.path);
        if (!page.noindex) expect(disallowed.some((d) => page.path.startsWith(d))).toBe(false);
      }
    }
  });

  it("puts real prices, the FAQ and benchmark numbers in the static HTML", async () => {
    const { renderAllPages } = await import("@/legal-prerender");
    const { TEAM_PRICE, usd } = await import("@/lib/billing");
    const { PRICING_FAQ } = await import("@/lib/pricing-content");
    const pages = renderAllPages();
    const pricing = pages.find((p) => p.path === "pricing")!;
    expect(pricing.html).toContain(usd(TEAM_PRICE.month));
    for (const f of PRICING_FAQ) expect(pricing.html).toContain(f.q);
    const faq = pricing.jsonLd?.[0] as { "@type": string; mainEntity: { name: string }[] };
    expect(faq["@type"]).toBe("FAQPage");
    expect(faq.mainEntity.map((q) => q.name)).toEqual(PRICING_FAQ.map((f) => f.q));
    const benchmark = pages.find((p) => p.path === "benchmark")!;
    expect(benchmark.html).toMatch(/\d+\.\d%/);
    expect(benchmark.lastmod).toBeTruthy();
  });
});

describe("sitemap", () => {
  it("writes loc and a date-only lastmod, and nothing else", async () => {
    // @ts-expect-error: plain JavaScript build script
    const { sitemapXml } = await import("../scripts/sitemap.mjs");
    const xml: string = sitemapXml([
      { loc: "https://verdyx.dev/", lastmod: "2026-12-07T10:08:06Z" },
      { loc: "https://verdyx.dev/status" },
      { loc: "https://verdyx.dev/a&b", lastmod: "not a date" },
    ]);
    expect(xml).toMatch(/^<\?xml version="1.0" encoding="UTF-8"\?>\n<urlset xmlns="http:\/\/www.sitemaps.org\/schemas\/sitemap\/0.9">/);
    expect(xml).toContain("<url><loc>https://verdyx.dev/</loc><lastmod>2026-12-07</lastmod></url>");
    expect(xml).toContain("<url><loc>https://verdyx.dev/status</loc></url>");
    expect(xml).toContain("<url><loc>https://verdyx.dev/a&amp;b</loc></url>");
    expect(xml).not.toMatch(/changefreq|priority/);
  });
});

describe("Cloudflare Pages routing", () => {
  const redirects = read("client/public/_redirects")
    .split("\n")
    .filter((l) => l.trim() && !l.startsWith("#"))
    .map((l) => l.trim().split(/\s+/));

  it("has no catch-all that would serve one page's tags at every URL", () => {
    expect(redirects.some(([from]) => from === "/*")).toBe(false);
  });

  it("serves every client route: prerendered, redirected or rewritten to the app shell", async () => {
    const { renderAllPages } = await import("@/legal-prerender");
    const prerendered = new Set(renderAllPages().map((p) => `/${p.path}`));
    const app = read("client/src/App.tsx");
    const routes = [...app.matchAll(/<Route path="([^"]+)"/g)].map((m) => m[1]);
    expect(routes.length).toBeGreaterThan(10);
    const matches = (rule: string, route: string) =>
      rule.endsWith("/*") ? route.startsWith(rule.slice(0, -1)) : rule === route;
    for (const route of routes) {
      if (route === "/api" || prerendered.has(route) || ["/privacy", "/terms", "/sla"].includes(route)) continue;
      const rule = redirects.find(([from]) => matches(from, route.replace(/:[^/]+/g, "x")));
      expect(rule, `no _redirects rule for ${route}`).toBeTruthy();
      expect(["200", "301"]).toContain(rule![2]);
      // The shell is app.html, served at /app. A rewrite to "/app.html" answers 308.
      if (rule![2] === "200") expect(rule![1]).toBe("/app");
    }
  });
});

describe("structured data and llms.txt", () => {
  const html = read("client/index.html");
  const graph = JSON.parse(html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)![1])["@graph"];

  it("names the organisation's real profiles and a contact", () => {
    const org = graph.find((n: { "@type": string }) => n["@type"] === "Organization");
    expect(org.sameAs).toContain("https://github.com/deep60/Verdyx");
    expect(org.email).toBe("support@verdyx.dev");
  });

  it("lists the Team plan at the price the pricing page shows", async () => {
    const { TEAM_PRICE } = await import("@/lib/billing");
    const app = graph.find((n: { "@type": string }) => n["@type"] === "SoftwareApplication");
    expect(app.description).toBeTruthy();
    const team = app.offers.find((o: { name: string }) => o.name === "Team");
    expect(Number(team.price)).toBe(TEAM_PRICE.month);
  });

  it("publishes an llms.txt that links only to verdyx.dev pages that exist", async () => {
    const txt = read("client/public/llms.txt");
    expect(txt).toMatch(/^# Verdyx\n\n> /);
    const { renderAllPages } = await import("@/legal-prerender");
    const known = new Set([...renderAllPages().map((p) => `/${p.path}`), "/.well-known/security.txt"]);
    const links = [...txt.matchAll(/\]\((https:\/\/verdyx\.dev[^)]*)\)/g)].map((m) => new URL(m[1]).pathname);
    expect(links.length).toBeGreaterThan(5);
    for (const l of links) expect(known.has(l), l).toBe(true);
  });
});
