# Verdyx ML

Trained models for the analysis engine, and the small service that runs them.

Stage 1, here now: **a Windows-program (PE) model**. It's LightGBM trained on
[EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) with EMBER's own
feature extractor, and it has:

- **Realistic testing.** Training uses older files and testing uses newer
  ones. No random split anywhere.
- **Fixed false-positive thresholds.** "Malicious" is set at 0.1% false
  positives and "suspicious" at 1%. Both are chosen on held-out weeks, then
  reported on later weeks.
- **Calibrated scores.** Isotonic regression makes 0.9 mean "about 90% of
  files like this were malicious", so the engine's confidence averages fairly
  with the others.
- **Explanations.** Exact SHAP values (LightGBM's built-in TreeSHAP) name the
  imports, sections, strings and header fields that pushed the score. One
  example: `imported function: kernel32.dll:virtualallocex`.
- **A quality gate.** A model that misses the bar is still installed, but it's
  advisory: it's shown on results and doesn't vote.

```
 analysis-engine (Rust)  ──POST file bytes──▶  ml-service (Python, this dir)
   pe_model_analyzer.rs   ◀── verdict, calibrated probability, SHAP reasons ──
```

The model runs in Python because EMBER2024's features come from Python's
`pefile` and `signify`. That includes `pefile`'s own parser warnings, which no
Rust re-implementation could match exactly. Training and serving share
`verdyx_ml/pe_features.py`, so the model always sees features computed by the
same code.

## Train the model (on your Mac or a Linux machine)

You need:

- **Disk:** about 80 GB free. That's the downloaded data (Win32, Win64 and
  .NET are about 30 GB) plus the vectorized cache (about 30 GB).
- **RAM:** 32 GB for the full training set. With 16 GB, use
  `--train-sample 0.5`.
- **Time:** about 1–2 hours to vectorize and a few hours to train, depending
  on cores.
- **Python:** 3.11. On macOS, also run `brew install libomp`, which LightGBM
  needs.

```bash
cd ml
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

```bash
python -m verdyx_ml.train_pe --data-dir ~/ember2024 --out-dir ./bundle --download
```

`--download` fetches the data the first time; drop it on later runs. The
vectorized features are cached in `~/ember2024/verdyx_cache`, so retraining
with different settings skips the slow part.

The output goes to `./bundle`:

| File | What it is |
|---|---|
| `model.txt` | LightGBM model, tens of MB |
| `calibration.json` | Raw score → probability mapping |
| `bundle.json` | Thresholds, every evaluation number, the gate result, training settings |
| `report.md` | The evaluation in plain words. **Read this before deploying.** |
| `family-model.txt`, `family.json` | Only with `--families`: the family model (see below) |

The command exits with status 0 if the model passed the quality gate and 2 if
it didn't. The default gate, measured on the test weeks, is: AUC ≥ 0.97,
detection ≥ 70% at the malicious threshold, false positives ≤ 0.3% at the
malicious threshold, and calibration error ≤ 0.05. To change a limit, pass it,
for example `--min-test-tpr-at-malicious-threshold 0.8`.

The report includes:

- the four time slices (fit / valid / calib / test) with their date ranges
- detection and false-positive rates at both thresholds on the test weeks
- detection at 0.1% FPR **if tuned on the test data itself**. That's the number
  papers usually quote; it appears only for comparison
- the challenge set: evasive malware that EMBER2024 holds out
- a calibration table, month-by-month drift, per file type, and the biggest
  malware families

### Malware family labels

Add `--families` to also train the family model, which names the likely
family of a flagged file ("likely agenttesla, 94%"):

```bash
python -m verdyx_ml.train_pe --data-dir ~/ember2024 --out-dir ./bundle --families
```

To add it to a bundle you already have, without retraining the verdict model
(it reuses the cached features; pass the same `--train-sample` as before):

```bash
python -m verdyx_ml.family --data-dir ~/ember2024 --bundle-dir ./bundle
```

It is a second LightGBM model, trained only on malicious files that EMBER2024
labels with a family, on the same time split. It picks one of the 100 most
common families (each needs 50 or more training files) or "other". It never
decides whether a file is malicious: the service asks it only about files the
verdict model flagged.

A wrong family is worse than none, so it names a family only when confident:
the threshold is set on the calibration weeks so that at least 90% of the
names shown there were right. Its gate, on the test weeks: at least 90% of
shown names right, and at least half of the files from a known family named
correctly. A family model that fails its gate is installed but its names are
not shown. `report.md` gets a **Malware families** section: how often names
were right, how many files got one, how often a family the model never saw
was given a name anyway, and precision and recall per family.

It adds two files to the bundle: `family-model.txt` and `family.json`. Flags:
`--family-classes`, `--family-min-count`, `--family-max-per-class` (training
files kept per family, default 5000, which bounds time and memory),
`--family-min-precision`, `--min-family-test-precision`,
`--min-family-test-coverage`. A model trained with the defaults is a few tens
of MB; the service refuses one over 100 MB (it runs in a 1 GB container), and
`/health` says so. Training with `--families` needs about 7 GB more memory.
Retraining the PE model without `--families` removes an older family model
from the bundle.

## Deploy it

The service runs on the **worker**, an Always Free Ampere A1 VM next to the main
1 GB VM, together with ClamAV. Its setup, from creating the VM to pointing the
engine at it, is in [`deploy/worker/README.md`](../deploy/worker/README.md).

The engine status page now lists **Windows Program Model (EMBER2024)**, and
every scanned `.exe` or `.dll` gets a detection with a `summary`
("Main reasons: …") and full `explanation` metadata. Non-PE files are never
sent to the service.

To update the model, replace the bundle files in
`/opt/verdyx-worker/ml-models/pe` on the worker and run
`sudo docker restart verdyx-ml-service`. The family model's two files go in
the same folder; `/health` shows `pe_model.family` once it is loaded, and
flagged Windows programs then show "Likely family" on their report and in
webhooks (`family`, with `source: "model"`). The image itself is rebuilt by CI and kept
up to date by Watchtower.

Settings on the engine side, in `.env`:

| Variable | Default | Meaning |
|---|---|---|
| `PE_MODEL_URL` | unset (off) | ML service address |
| `PE_MODEL_VOTE` | `auto` | `auto`: vote only if the gate passed. `always` / `never` |
| `ML_SERVICE_TOKEN` | unset | Shared secret, sent as `X-Verdyx-ML-Token` |
| `PE_MODEL_TIMEOUT_SECS` | 20 | Per-file timeout |

## Stage 3: the URL and phishing model

The goal is to catch new phishing links that the feeds miss. The model is
LightGBM on two kinds of features, both built by `url_features.py`:

- **The address:** its shape, sign-in words, a brand's name on a site that
  isn't the brand's, cloud storage or free hosting, and redirects.
- **The page the engine already fetched:** password forms and where they
  send data, Telegram and Discord drop points, brand names in the title,
  obfuscated scripts, and title and form-label words.

When the page is down, the model scores the address alone. Feed results and
domain age are not features, so it can't learn to copy the feeds.

There is no good public dataset of dated phishing pages, so the worker
collects one. Testing on the newest weeks needs about **4 weeks** of data
before the first real training run.

### 1. Collect (on the worker)

The `url-collector` container runs from the same image as the ML service. It's
in `deploy/worker/docker-compose.yml`, and
[`deploy/worker/README.md`](../deploy/worker/README.md#7-collect-pages-for-the-url-model)
explains how to start it. Every hour it:

- **Fetches new phishing links** from the OpenPhish community feed and
  Phishing.Database. Verdyx doesn't vote with either feed, so the test stays
  honest.
- **Fetches about 500 benign pages a day**, split evenly between two sources:
  - real sign-in pages of the brands phishing copies, from
    `verdyx_ml/data/login_pages.txt`;
  - random sites from the Tranco top 100,000, with their home page and one
    deeper page each.

It writes daily shards to `/opt/verdyx-worker/url-data`, capped at 10 GB with
the oldest deleted first.

The fetch rules:

- It refuses any address that isn't public.
- It runs no JavaScript.
- It reads at most 512 KB per page.

A phishing link that now redirects to the real brand is kept without the page.

With `ABUSE_CH_API_KEY` and `GOOGLE_SAFE_BROWSING_API_KEY` set on the worker,
each phishing link is also looked up in URLhaus and Safe Browsing when it's
collected. The report uses that to show how much the model catches of what
the feeds missed.

### 2. Copy the data to your Mac

```bash
rsync -a -e "ssh -i ~/.ssh/verdyx-oracle" ubuntu@<WORKER_PUBLIC_IP>:/opt/verdyx-worker/url-data/ ~/verdyx-url-data/
```

### 3. Optional: the Phishpedia bootstrap

[Phishpedia](https://github.com/lindsey98/Phishpedia)'s datasets add about
30,000 older phishing and 30,000 benign pages. They only ever train, never
test. Download `phish_sample_30k` and `benign_sample_30k` from the project's
dataset page and unpack both into one folder, such as `~/phishpedia`. Each site
is a folder with `info.txt` (its URL) and `html.txt`.

### 4. Train

```bash
python -m verdyx_ml.train_url --data-dir ~/verdyx-url-data --out-dir ./url-bundle --bootstrap ~/phishpedia
```

The data is split by time, oldest first:

- the newest ~40% is the test set;
- the ~30% before it sets the thresholds and the calibration;
- the rest trains the model.

No registered domain and no page appears on both sides of a split, so copies
of one kit can't inflate the score. Real login pages are split by brand
instead of by date.

The bundle has the same four files as the PE model, and the command exits 2 if
the gate fails. The gate, on the test weeks:

- AUC ≥ 0.97;
- detection ≥ 60% at the malicious threshold;
- false positives ≤ 0.3% at the malicious threshold;
- calibration error ≤ 0.05;
- benign test pages from at least 5,000 different sites, so the false-positive rate means something (a real login page fetched every day counts once).

### 5. Read `report.md`

Its sections, in order:

- **Gate:** each check and its value.
- **Test:** detection and false positives at both thresholds.
- **Missed by feeds:** detection on test links that neither URLhaus nor Safe
  Browsing listed. This is the number that answers "does it catch what feeds
  miss".
- **Real login pages:** false positives on real brands' sign-in pages the
  model never trained on.
- **Address only:** how it does when the page is down.
- **Data:** the splits, their dates, and what was dropped and why.

### 6. Deploy

Copy the bundle to `/opt/verdyx-worker/ml-models/url` on the worker, restart
`verdyx-ml-service`, and set `URL_MODEL_URL` on the main VM. The worker README
has the commands, in
[section 8](../deploy/worker/README.md#8-install-the-url-model-after-training).

The URL scanner then sends the model each URL it scans: the address, the
redirects and the page it already fetched. Only the model's answer is stored
with the scan, never the page.

Settings on the engine side, in `.env`:

| Variable | Default | Meaning |
|---|---|---|
| `URL_MODEL_URL` | unset (off) | ML service address |
| `URL_MODEL_VOTE` | `auto` | `auto`: vote only if the gate passed. `always` / `never` |
| `URL_MODEL_TIMEOUT_SECS` | 10 | Per-URL timeout; a slow answer is "unavailable", never a verdict |
| `ML_SERVICE_TOKEN` | unset | Shared with the PE model |

It never votes on well-known sites, and it is never strong enough to
overrule the other engines on its own.

### 7. Retrain monthly

Copy the newest data and train again. The newest weeks become the test set
each time, so the report shows how the model holds up on phishing it has
never seen. A model that fails the gate is still installed as advisory and
doesn't vote.

## Train on confirmed reports (analyst feedback)

Signed-in users can report a wrong verdict on a scan. You confirm or reject
each report on the admin page (Reported verdicts). A confirmed report keeps
a training example, unless the scan's owner turned off "Don't use our files
to improve the models":

- a Windows program keeps its feature vector, never the file;
- a link keeps its address, final address and redirects, never the page.

Download the examples from the admin page ("Export Windows program examples"
and "Export link examples") and pass them to the trainers:

```bash
python -m verdyx_ml.train_pe --data-dir ~/ember2024 --out-dir ./bundle --feedback ~/Downloads/verdyx-feedback-pe.jsonl.gz
python -m verdyx_ml.train_url --data-dir ~/verdyx-url-data --out-dir ./url-bundle --feedback ~/Downloads/verdyx-feedback-url.jsonl.gz
```

- Each confirmed example counts five times as much as a public one, and is
  used for training only: never for validation, calibration or the test
  set, so the quality gate still measures public data.
- The newest fifth of confirmed reports is held out. `report.md`'s "Past
  mistakes" section says how many of those the new model gets right.
- Windows program examples made with another feature layout (an older
  model) are skipped; link examples whose domain is in the test data are
  dropped. The report counts both.
- Each export is rebuilt in full, so reports deleted with a scan, account or
  team are gone from the next export. Replace your old files with it.

## Develop

```bash
cd ml && pip install -r requirements-dev.txt && python -m pytest -q tests
```

The tests build real (harmless, one-instruction) Windows executables, run the
real EMBER extractor on them, and then exercise the whole path on miniature
EMBER-format data: train → split by time → calibrate → gate → bundle → HTTP
scoring with SHAP. On macOS, if LightGBM can't find `libomp`, either
`brew install libomp` or point it at scikit-learn's bundled copy:
`DYLD_LIBRARY_PATH=$(python -c 'import sklearn,os;print(os.path.join(os.path.dirname(sklearn.__file__),".dylibs"))')`.

## Pinned versions, and why

Everything in `requirements.txt` is exact, because the model is only as good as
the match between training features and production features. EMBER2024
(`thrember`) is pinned to a commit. `signify` is held at 0.9.3: every version
below 0.9.2 has a high-severity advisory in the authenticode parser this service
runs on untrusted uploads. thrember was written for 0.7's API, so
`pe_features.py` adapts 0.9's to it. On 229 real Windows programs (120 signed)
the features are identical to 0.7.1's, value for value.

## Roadmap

| Stage | What | Status |
|---|---|---|
| 1 | PE model: LightGBM on EMBER2024, time-split testing, calibration, SHAP, quality gate | **done** (needs your training run) |
| 2 | Byte-level deep model (MalConv2) on SOREL-20M/BODMAS for packed and new malware | next; needs a GPU to train and more RAM than the 1 GB box to serve |
| 3 | URL and phishing: LightGBM on the address and the fetched page, trained on dated pages the worker collects | **built**: collecting on the worker; train after about 4 weeks of data |
| — | Family labels: EMBER2024 already has a family per sample (it's in the report) | planned, after stage 2 |
| — | Analyst feedback: confirmed reports of wrong verdicts become training labels | **built** |
