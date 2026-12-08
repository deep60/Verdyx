// Write the public pages as static HTML after `vite build`, plus the app shell,
// the 404 page and the sitemap.
//
// The app renders every page in the browser, so a crawler, AI answer engine or
// link preview that doesn't run JavaScript (GPTBot, ClaudeBot, Slack, LinkedIn,
// WhatsApp) would see the same empty page and the same title for every URL.
// Each file written here has that page's own title, description, canonical URL
// and share tags, and its text inside #root. The app still loads on top and
// takes over as usual.
//
// Files written to dist/public:
//   index.html, pricing.html, …  one per public page (Cloudflare Pages serves
//                                 pricing.html at /pricing)
//   app.html                      the bare app, with no page's tags, for the
//                                 signed-in routes listed in _redirects
//   404.html                      the same bare app for every other path; Pages
//                                 serves it with status 404
//   sitemap.xml                   every indexable page, with lastmod
import { execFileSync } from "node:child_process";
import { readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { sitemapXml } from "./sitemap.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const publicDir = path.join(root, "dist/public");
const ssrDir = path.join(root, "dist/prerender");
const SITE = "https://verdyx.dev";
const OG_IMAGE = `${SITE}/og-image.png`;
const OG_IMAGE_ALT = "Verdyx: malware verdicts you can audit, engine by engine";

const escape = (s) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/** Same rule as pageTitle() in src/lib/seo.ts: add the brand once. */
const pageTitle = (t) => (/verdyx/i.test(t) ? t : `${t} | Verdyx`);

/** JSON for a <script> element: `<` escaped so text can't close the element. */
const jsonForScript = (data) => JSON.stringify(data).replaceAll("<", "\\u003c");

const { renderAllPages } = await import(pathToFileURL(path.join(ssrDir, "legal-prerender.js")).href);
const template = await readFile(path.join(publicDir, "index.html"), "utf8");

if (!template.includes('<div id="root"></div>') || !template.includes("</head>")) {
  throw new Error("prerender: dist/public/index.html no longer has an empty #root and a </head>");
}

// index.html's site-wide defaults are marked data-seo-default. Each page
// replaces them with its own (also marked, so <SEO> removes them on start).
const defaults = /^[ \t]*<(title|meta|link)\b[^>]*\bdata-seo-default\b[^>]*>(?:[^<]*<\/title>)?[ \t]*\r?\n/gm;
const base = template.replace(defaults, "");
if (base === template) {
  throw new Error("prerender: index.html has no data-seo-default tags to replace");
}

const withHead = (html, lines) => html.replace("</head>", `    ${lines.join("\n    ")}\n  </head>`);

// --- Git dates for the sitemap -------------------------------------------
// A shallow clone knows only its newest commit, which would date every page
// today. Leave lastmod out then, rather than send a wrong one.
let shallow = true;
try {
  shallow = execFileSync("git", ["rev-parse", "--is-shallow-repository"], { cwd: root, encoding: "utf8" }).trim() !== "false";
} catch {
  // Not a git checkout.
}
if (shallow) console.warn("prerender: no full git history, so the sitemap has no lastmod for source-dated pages");

function lastCommitDate(files) {
  if (shallow || !files?.length) return undefined;
  try {
    const out = execFileSync("git", ["log", "-1", "--format=%cI", "--", ...files], { cwd: root, encoding: "utf8" }).trim();
    return out || undefined;
  } catch {
    return undefined;
  }
}

// --- Pages ----------------------------------------------------------------
const pages = renderAllPages();
const sitemap = [];
for (const page of pages) {
  const title = escape(pageTitle(page.title));
  const description = escape(page.description);
  const url = `${SITE}/${page.path}`;
  const head = [
    `<title data-seo-default>${title}</title>`,
    `<meta data-seo-default name="description" content="${description}" />`,
    page.noindex
      ? `<meta data-seo-default name="robots" content="noindex, nofollow" />`
      : `<link data-seo-default rel="canonical" href="${url}" />`,
    `<meta data-seo-default property="og:type" content="website" />`,
    `<meta data-seo-default property="og:url" content="${url}" />`,
    `<meta data-seo-default property="og:title" content="${title}" />`,
    `<meta data-seo-default property="og:description" content="${description}" />`,
    `<meta data-seo-default property="og:image" content="${OG_IMAGE}" />`,
    `<meta data-seo-default property="og:image:width" content="1200" />`,
    `<meta data-seo-default property="og:image:height" content="630" />`,
    `<meta data-seo-default property="og:image:alt" content="${escape(OG_IMAGE_ALT)}" />`,
    `<meta data-seo-default name="twitter:card" content="summary_large_image" />`,
    `<meta data-seo-default name="twitter:title" content="${title}" />`,
    `<meta data-seo-default name="twitter:description" content="${description}" />`,
    `<meta data-seo-default name="twitter:image" content="${OG_IMAGE}" />`,
    // Page-specific structured data stays after the app starts (no data-seo-default).
    ...(page.jsonLd ?? []).map((d) => `<script type="application/ld+json">${jsonForScript(d)}</script>`),
  ];

  const html = withHead(base, head).replace('<div id="root"></div>', `<div id="root">${page.html}</div>`);

  // `privacy.html`, not `privacy/index.html`: Cloudflare Pages serves it at
  // /privacy directly, where a directory would first redirect to /privacy/.
  const file = page.path === "" ? "index.html" : `${page.path}.html`;
  await writeFile(path.join(publicDir, file), html);
  console.log(`prerendered /${page.path} (${page.html.length} bytes of content)`);

  if (!page.noindex) sitemap.push({ loc: url, lastmod: page.lastmod ?? lastCommitDate(page.sources) });
}

// --- App shell and 404 ----------------------------------------------------
// No canonical, description or share tags: these are served for signed-in
// routes and unknown paths, and must not claim to be any public page. <SEO>
// removes the placeholder title and robots tag once the page renders.
const shell = withHead(base, [
  `<title data-seo-default>Verdyx</title>`,
  `<meta data-seo-default name="robots" content="noindex" />`,
]);
await writeFile(path.join(publicDir, "app.html"), shell);
await writeFile(path.join(publicDir, "404.html"), shell);
console.log("wrote app.html and 404.html (app shell, noindex)");

// --- Sitemap --------------------------------------------------------------
await writeFile(path.join(publicDir, "sitemap.xml"), sitemapXml(sitemap));
console.log(`wrote sitemap.xml (${sitemap.length} pages)`);

await rm(ssrDir, { recursive: true, force: true });
