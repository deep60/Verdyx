// sitemap.xml from a list of pages. Used by prerender-legal.mjs at build time.
//
// Only <loc> and <lastmod>: Google ignores <changefreq> and <priority>, and
// uses <lastmod> only when it's accurate, so a page without a trustworthy
// date gets none.

const escapeXml = (s) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/**
 * @param {{ loc: string; lastmod?: string }[]} entries
 * @returns {string}
 */
export function sitemapXml(entries) {
  const urls = entries.map(({ loc, lastmod }) => {
    const date = lastmod ? new Date(lastmod) : null;
    const mod = date && !Number.isNaN(date.getTime()) ? `<lastmod>${date.toISOString().slice(0, 10)}</lastmod>` : "";
    return `  <url><loc>${escapeXml(loc)}</loc>${mod}</url>`;
  });
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls,
    "</urlset>",
    "",
  ].join("\n");
}
