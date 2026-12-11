# URL and phishing model: design

Status: draft for approval. Date: 2026-12-11.

## Why

Verdyx already checks links well:
- Threat feeds: URLhaus, ThreatFox, Google Safe Browsing and VirusTotal.
- Look-alike brand names.
- Domain age and TLS.
- Sign-in kits stored on cloud storage.
- Password forms that post to another site.

What none of these catch reliably is a phishing link **too new for any feed to list**, on an address the rules don't recognise. The goal of this model is to catch those links, the ones feeds miss.

It is roadmap stage 3 in `ml/README.md`. It's built the way stage 1, the Windows program model, was built: trained on your Mac, served by the ML service on the worker, and voting only when it passes a quality gate.

## Goals

- Score a URL scan from **the address and the page Verdyx already downloads**, and add one vote, "URL Model", to the URL consensus.
- Be measured the way it will be used: tested on links **first seen after** everything it trained on, and reported separately on the links the feeds did not list.
- Very few false alarms. "Malicious" is set at 0.1% false positives on held-out benign pages, as for the Windows model.
- Explain every verdict: the top reasons (SHAP), in plain words, as the Windows model does.
- Keep working when the page is already down, using the address alone, with that stated in the result.

## Non-goals

- Screenshot or visual similarity (approach C). It's too heavy for the current servers; it stays on the roadmap.
- Running page JavaScript, or using a headless browser.
- Replacing the rules or feeds. The model is one more vote.
- Using customer scans as training data. The collector gathers its own links.

## Anti-goals: a failure even if it works

- **Flagging real login pages.** If the model learns "login form = phishing", it's useless. Benign training data must include real sign-in pages of real brands, not just home pages.
- **Learning the dataset instead of phishing.** For example, learning that one source's pages look a certain way, or memorising hosts the feeds already list. Splitting by time and by domain, and keeping feed results out of the features, guard against this.
- **Inputs that differ between training and serving.** Features are computed by one Python module that both the trainer and the service use, as `pe_features.py` is.

## Constraints

- **Worker:** an Oracle A1 VM, arm64, 2 OCPUs, 12 GB RAM and a 50 GB disk. It already runs ClamAV and the ML service. The ML service uses the standard-library HTTP server with bounded concurrency.
- **Main VM:** 1 GB of RAM, so nothing new runs there.
- **Training:** your Mac's CPU, in under an hour once data is collected.
- **Python:** 3.11 with exact version pins, as in `ml/requirements.txt`. New dependencies must be pure-Python or have arm64 wheels.
- **Untrusted pages:** fetched pages are hostile input. Size caps, timeouts, no script execution, and the same private-address and SSRF protections as `url_policy.rs`.
- **Off by default:** nothing changes until `URL_MODEL_URL` is set, as with `PE_MODEL_URL`.

## Approaches considered

| | What it reads | Trade-off |
|---|---|---|
| A | Address only | Trains in minutes and works when the page is down. Misses phishing on hacked or cloud-hosted sites, whose addresses look normal, and tends to learn dataset quirks. |
| **B (chosen)** | Address + the page's HTML | A phishing page has to ask for credentials, which is hard to hide, so this catches much more of what feeds miss. Needs pages saved while they're live, hence the collector. |
| C | B + screenshot similarity to real login pages | Strongest on brand look-alikes, but needs a headless browser per scan. Too heavy now. |

Chosen: **B**, by you on 2026-12-11.

## Design

### 1. Features: `ml/verdyx_ml/url_features.py`

One function, `extract(url, final_url, html) -> UrlFeatures`, returns a fixed-length float vector plus a readable dictionary for explanations. Training and the service both call it. A missing page (`html=None`) sets the page features to NaN, which LightGBM handles natively.

**Address features** (from `final_url`, and from `url` where they differ):
- Lengths.
- Counts of digits, hyphens, dots and subdomain levels.
- IP-address host, punycode (`xn--`) host, and port.
- Top-level domain as a category.
- Character entropy of the host and the path.
- Sign-in words in the host or path: login, verify, secure, account, update, wallet and similar.
- A brand name in the host or path while the registered domain isn't that brand's. This reuses the brand list from the URL checks, exported to a shared JSON file so Rust and Python read the same list.
- Free-hosting or cloud-storage host, from the list in `phishing_pages.rs`, exported the same way.
- Redirect count, and whether the final registered domain differs from the submitted one.

**Page features** (HTML capped at 512 KB, parsed with the standard library's `html.parser`):
- Forms and password fields.
- Where forms send data: another site, empty, `mailto:`, or a script on a different host.
- Known exfiltration endpoints: Telegram bot API, Discord webhooks, form services.
- Brand names in the title and visible text that don't match the host.
- Links: count, share pointing to another site, share that go nowhere (`#`, `javascript:void`).
- Favicon from another site.
- Iframes and hidden inputs.
- Obfuscation: `atob`, `unescape`, `eval`, `fromCharCode`, long base64 strings.
- Meta refresh, visible text length, and script count.
- Title and form-label words, hashed into 1,024 buckets.

**Left out on purpose:**
- **Feed results.** That would teach it to copy the feeds.
- **Domain age.** The bootstrap data can't supply it at collection time, and a feature that's missing in one source and present in another leaks the source. The URL checks already vote on domain age.

### 2. Data

**a. Bootstrap (training only, never testing).** The Phishpedia and PhishIntention datasets: about 30,000 phishing and 30,000 benign pages, each with URL and HTML. They're a few years old, so they only seed training; all testing uses collected data. Their research licence needs your OK (see Open questions).

**b. Collector: `ml/verdyx_ml/collect_urls.py`**, run on the worker as its own small container on a schedule.

- **Phishing links:** every hour, pull the newest links from public phishing feeds that are not among the feeds Verdyx votes with, so test results are honest: the OpenPhish community feed and the Phishing.Database lists. Fetch each new link within about an hour of first seeing it.
- **Benign links:** each day, sample about 500 pages from the Tranco top-sites list, so two test weeks hold the 5,000 benign pages the gate needs. This includes:
  - real sign-in pages of well-known brands, from a curated list of about 300 login URLs kept in the repo;
  - deeper pages, not only home pages.
- **Fetching:** no JavaScript, 512 KB cap, 10-second timeout, at most 5 redirects, and the same address blocklist as the engine.
- **What's stored per link:** URL, final URL, redirect chain, HTML (gzip), when first seen, when fetched, source, label, and HTTP status.
  - Pages that are already down are kept, marked as down, so the model learns address-only scoring too.
  - Data is written as daily gzip JSON-lines shards under `/opt/verdyx-worker/url-data`.
  - Total disk use is capped at 10 GB; the oldest shards go first.
- **"Missed by feeds":** at fetch time, if abuse.ch and Safe Browsing keys are set on the worker, the collector looks the link up in URLhaus and Safe Browsing and records whether either listed it. That record is the "missed by feeds" mark the report uses. It is never a feature.
- **Duplicates:** the same kit is uploaded thousands of times, so links are grouped by registered domain and by a hash of the normalised HTML.

**c. Getting the data to your Mac.** A `make url-data` target (or a documented `rsync` command) copies the shards from the worker. No customer data is included.

### 3. Training: `ml/verdyx_ml/train_url.py`

This mirrors `train_pe.py` and reuses `calibration.py`, `metrics.py`, `bundle.py` and `explain.py`.

- **Time split on collected data, by first-seen date:**
  - **Train:** bootstrap data plus older collected data.
  - **Validation weeks:** used to pick the thresholds and fit isotonic calibration.
  - **Test:** the newest weeks.
- **Domain split:** a registered domain, and an HTML-hash group, never appears on both sides of a split.
- **Page down during training:** 15% of training rows are copied with their page features blanked, so address-only scoring is learned, not guessed.
- **Thresholds:** malicious at 0.1% false positives and suspicious at 1%, picked on the validation weeks.
- **Quality gate**, on the test weeks:

| Check | Limit |
|---|---|
| AUC | ≥ 0.97 |
| Detection rate at the malicious threshold | ≥ 60% |
| False-positive rate at the malicious threshold | ≤ 0.3% (same as the Windows model) |
| Calibration error (ECE) | ≤ 0.05 |
| Benign test pages, for the false-positive rate to mean anything | ≥ 5,000 |

- **Report (`report.md`):**
  - every metric above;
  - detection rate on the **missed-by-feeds** subset, which is the number that answers "does it catch what feeds miss";
  - false positives on the curated real-login pages;
  - address-only performance.
- **Command:**

  ```bash
  python -m verdyx_ml.train_url --data-dir ~/verdyx-url-data --out-dir ./url-bundle [--bootstrap ~/phishpedia]
  ```

  It exits with code 2 if the gate fails. The bundle is still written, as for the PE model.

### 4. Serving: ML service

- **New endpoint `POST /v1/url/score`:**
  - **Request:** a JSON body `{url, final_url, redirects, html}`; `html` is optional and capped at 512 KB.
  - **Response:** `{verdict, probability, raw_score, thresholds, reasons, page_used, model_version, quality_gate_passed}`.
- **Loading:** from `ML_URL_BUNDLE_DIR` (default `/models/url`). If that directory is missing, the endpoint returns 503 and the PE model is unaffected.
- **`/health`:** reports the PE and URL models separately.
- **Token and concurrency:** the same `ML_SERVICE_TOKEN` check, and the same concurrency limit, shared between both models.

### 5. Engine (Rust)

- **Keep the page:** `UrlScanner::analyze_content` keeps the HTML it already fetched (capped at 512 KB) in a field marked `#[serde(skip)]`, so it's never stored in the database.
- **New client `url_model.rs`** in the analysis engine, modelled on `pe_model_analyzer.rs`:
  - settings `URL_MODEL_URL`, `URL_MODEL_VOTE` (`auto` / `always` / `never`) and `URL_MODEL_TIMEOUT_SECS` (default 10), plus the shared token;
  - on timeout or error: an "unavailable" detection, never a verdict.
- **One more vote:** `url_detections` adds a **URL Model** detection, `EngineType::Ml`:
  - It votes only when the gate passed (with `auto`). Otherwise it's advisory, with its prediction and reasons shown.
  - When the host is a trusted or popular site (`host_is_trusted`), it doesn't vote, the same way the feeds are handled. This is a backstop against the anti-goal above.
  - It is never marked as strong evidence, so it can't overrule other engines on its own.
- **Status:** `/engines` lists **URL Model** with online, advisory, or unavailable status.

### 6. Product surface

The engine appears through the live engine list automatically. Its reasons show like the Windows model's on the scan page. No other UI work is needed.

### 7. Rollout

1. **PR 1:** features, collector, trainer and tests. You start the collector on the worker.
2. **Wait about 4 weeks.** The gate needs about 4 weeks of collected data: 2 to train and validate, 2 to test.
3. **PR 2:** the service endpoint and the engine client. It ships off, because `URL_MODEL_URL` is unset.
4. **You train on your Mac**, copy the bundle to the worker and set `URL_MODEL_URL`. The model is advisory unless the gate passed.
5. **Retrain monthly** with the newest weeks as the test set. A model that fails the gate falls back to advisory automatically.

## Left to the builder

- The exact feature list within the groups above, and the TLD encoding.
- The curated login-page list: about 300 real sign-in URLs of brands from the existing brand list.
- How the collector is scheduled: a loop with a sleep, or cron inside the container.
- The test fixtures: small synthetic phishing and benign HTML pages. **No real phishing kits go in the repo.**

## Open questions for you

1. **Data licences.** Phishpedia/PhishIntention is a research dataset, and the OpenPhish community feed may limit commercial use. Can Verdyx use them? If not, the collector uses only openly licensed feeds (Phishing.Database, PhishStats), and training waits for about 4 to 6 weeks of collected data.
2. **Collector on the worker.** It will fetch live phishing pages from the worker's IP and use up to 10 GB of disk.
3. **Keys on the worker.** The "missed by feeds" number needs the abuse.ch and Safe Browsing keys in the worker's `.env`. You'd add them yourself.
