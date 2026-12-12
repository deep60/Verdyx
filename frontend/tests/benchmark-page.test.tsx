import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import Benchmark from "@/pages/benchmark";
import data from "@/data/benchmark.json";
import { fileTypeLabel, isSmallSample, SMALL_SAMPLE, sourceLabel, type BenchmarkData } from "@/lib/benchmark";
import { renderMarketingPages } from "@/legal-prerender";

vi.mock("@/components/navigation", () => ({ Navigation: () => null }));
vi.mock("@/components/footer", () => ({ Footer: () => null }));
vi.mock("@/components/seo", () => ({ SEO: () => null }));

const bench = data as BenchmarkData;

const page = () => renderToStaticMarkup(<Benchmark />);

describe("benchmark sample sizes", () => {
  it("calls a group small below the threshold, and never an empty one", () => {
    const t = (total: number) => ({ total, flagged: 0, malicious: 0, noVerdict: 0 });
    expect(isSmallSample(t(5))).toBe(true);
    expect(isSmallSample(t(SMALL_SAMPLE - 1))).toBe(true);
    expect(isSmallSample(t(SMALL_SAMPLE))).toBe(false);
    expect(isSmallSample(t(0))).toBe(false);
  });

  it("marks every small group on the page, and explains the mark", () => {
    const html = page();
    const small = [...bench.byFileType, ...bench.bySource].filter((g) => isSmallSample(g.consensus));
    expect(small.length).toBeGreaterThan(0);
    // The badge is the uppercase label; the note under each table repeats the words in plain text.
    expect(html.match(/uppercase[^"]*">Small sample<\/span>/g)?.length).toBe(small.length);
    expect(html.match(/data-testid="small-sample-note"/g)?.length).toBe(2);
  });

  it("marks small groups in the static page crawlers read", () => {
    const bm = renderMarketingPages().find((p) => p.path === "benchmark")!;
    for (const g of bench.byFileType.filter((x) => isSmallSample(x.consensus))) {
      expect(bm.html).toContain(`${fileTypeLabel(g.name)}</strong>`);
    }
    expect(bm.html).toContain("small sample: fewer than");
  });
});

describe("benchmark labels", () => {
  it("names the archive file type and the single-file clean groups", () => {
    expect(fileTypeLabel("archive")).toMatch(/Archives/);
    expect(sourceLabel("android-apps")).toBe("Android apps");
    expect(sourceLabel("pdf-documents")).toBe("PDF documents");
    expect(sourceLabel("office-documents")).toBe("Office documents");
    expect(sourceLabel("archives")).toBe("Archives, kept whole");
    expect(sourceLabel("python-3.12.7-embed-amd64")).toBe("python 3.12.7");
  });

  it("explains why archives aren't measured while the run has none", () => {
    const html = page();
    expect(bench.notMeasured.includes("Archive contents")).toBe(
      html.includes("this run&#x27;s set had no archives"),
    );
  });
});
