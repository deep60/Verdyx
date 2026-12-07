// Write the legal and public marketing pages as static HTML after `vite build`.
//
// The app renders every page in the browser, so a crawler or link preview
// that doesn't run JavaScript (Google's OAuth branding review, Slack,
// LinkedIn, WhatsApp) would see the same empty page and the same title for
// every URL. Each file written here has that page's own title, description,
// canonical URL and share tags, and its text inside #root. The app still loads
// on top and takes over as usual.
import { readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const publicDir = path.join(root, "dist/public");
const ssrDir = path.join(root, "dist/prerender");
const SITE = "https://verdyx.dev";

const escape = (s) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/** Same rule as pageTitle() in src/lib/seo.ts: add the brand once. */
const pageTitle = (t) => (/verdyx/i.test(t) ? t : `${t} | Verdyx`);

const { renderLegalPages, renderMarketingPages } = await import(
  pathToFileURL(path.join(ssrDir, "legal-prerender.js")).href
);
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

const pages = [...renderLegalPages(), ...renderMarketingPages()];
for (const page of pages) {
  const title = escape(pageTitle(page.title));
  const description = escape(page.description);
  const url = `${SITE}/${page.path}`;
  const head = [
    `<title data-seo-default>${title}</title>`,
    `<meta data-seo-default name="description" content="${description}" />`,
    `<link data-seo-default rel="canonical" href="${url}" />`,
    `<meta data-seo-default property="og:type" content="website" />`,
    `<meta data-seo-default property="og:url" content="${url}" />`,
    `<meta data-seo-default property="og:title" content="${title}" />`,
    `<meta data-seo-default property="og:description" content="${description}" />`,
    `<meta data-seo-default property="og:image" content="${SITE}/og-image.png" />`,
    `<meta data-seo-default name="twitter:card" content="summary_large_image" />`,
    `<meta data-seo-default name="twitter:title" content="${title}" />`,
    `<meta data-seo-default name="twitter:description" content="${description}" />`,
    `<meta data-seo-default name="twitter:image" content="${SITE}/og-image.png" />`,
  ].join("\n    ");

  const html = base
    .replace("</head>", `    ${head}\n  </head>`)
    .replace('<div id="root"></div>', `<div id="root">${page.html}</div>`);

  // `privacy.html`, not `privacy/index.html`: Cloudflare Pages serves it at
  // /privacy directly, where a directory would first redirect to /privacy/.
  await writeFile(path.join(publicDir, `${page.path}.html`), html);
  console.log(`prerendered /${page.path} (${page.html.length} bytes of content)`);
}

await rm(ssrDir, { recursive: true, force: true });
