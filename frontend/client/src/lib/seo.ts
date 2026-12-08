export const SITE = "https://verdyx.dev";
export const OG_IMAGE = `${SITE}/og-image.png`;
/** Same text as OG_IMAGE_ALT in scripts/prerender-legal.mjs. */
export const OG_IMAGE_ALT = "Verdyx: malware verdicts you can audit, engine by engine";

/** Page title with the brand appended once (never "Verdyx — … | Verdyx"). */
export function pageTitle(title: string): string {
  return /verdyx/i.test(title) ? title : `${title} | Verdyx`;
}

/** Canonical URL for a path: no query string, hash or trailing slash. */
export function canonicalUrl(path: string): string {
  const clean = path.split(/[?#]/)[0].replace(/\/+$/, "");
  return `${SITE}${clean || "/"}`;
}
