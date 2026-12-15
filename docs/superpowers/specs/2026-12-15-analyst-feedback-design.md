# Analyst feedback: wrong verdicts become training labels

## Intent

When Verdyx gets a file or a link wrong, the mistake should teach the models,
so they don't repeat it. Today nothing connects a wrong verdict to training.
The Windows program model (EMBER2024) and the URL model learn only from public
data.

This is roadmap item "Analyst feedback" in `ml/README.md`. Family labels come
next, as a separate piece of work.

## What exists today, and why it doesn't do this

- **Disputes** (`consensus_disputes`, `bounty-manager` disputes) belong to the
  bounty marketplace. They need a stake to open. Ordinary users can't say "this
  scan is wrong", so disputes would yield almost no labels. This design doesn't
  use them.
- **Uploaded files are deleted after 30 days** (`SAMPLE_RETENTION_DAYS`,
  `submissions.file_purged_at`). **URL pages are never stored**: the URL model
  only stores its answer.
- **PE features come from Python** (`ml/verdyx_ml/pe_features.py`, EMBER2024's
  own extractor). They can only be computed while the file still exists.
- **The privacy page** (`frontend/client/src/pages/privacy.tsx`) doesn't say
  that customer files may be used for training.

## Goals

1. **Report.** Anyone who can see a scan result can report a wrong verdict:
   - "should be: malicious" or "should be: safe";
   - a reason of 10–1,000 characters.
2. **Review.** Reports go into a review queue on the admin page.
   - **Only the site owner (admin role) confirms or rejects.** This is the
     user's decision.
   - The reviewer sees:
     - the scan's verdict and each engine's vote;
     - the reporter's reason;
     - what MalwareBazaar (files) or Safe Browsing (links) say right now, when
       those keys are set.
3. **Label.** A confirmed report becomes a labelled example. It stores the
   model's inputs at that moment, never the file or the page.
   - **File (Windows program, `.exe`/`.dll` that the PE model accepts):**
     - the ML service computes the EMBER2024 feature vector from the stored
       file;
     - the vector, the label and the date are saved.
   - **Link:** the URL, the final URL and the redirect chain from the scan,
     the label and the date are saved. These are address-only examples (no
     page).
     - Scans store only the redirect count today, so URL scans start storing
       the full chain (up to 20 URLs) in the scan result. That data lives and
       is deleted with the scan, like the rest of it.
     - Older scans without a chain give an example with the final URL only.
   - **Other file types** (Office, PDF, APK…) can be reported and confirmed.
     They are counted, but they produce no model example yet, and the review
     page says so.
4. **Train.** The monthly retraining reads confirmed examples:
   - `train_pe --feedback FILE` and `train_url --feedback FILE`;
   - each example counts with weight 5 (a starting value; the builder may
     tune it, with the reason given in the report);
   - feedback examples go into **training only**, never the time-split test
     set, so the quality gate still measures the public test data;
   - `report.md` gains a "Past mistakes" section: how many confirmed examples
     the new model gets right, out of how many, per label.
   - To keep that number honest, the newest 20% of confirmed examples (by
     confirmation date) are held out of training and used only for this
     section. They don't count toward the quality gate. The rest train.
   - The URL trainer applies its usual domain rule to feedback: a feedback
     link whose registered domain is in the test, calib or valid split is
     dropped. The report says how many were dropped.
5. **Export.** The admin can download confirmed examples as one gzipped JSON
   Lines file for each model, which the trainer reads. Training stays on the
   owner's Mac, as today.
6. **Tell the reporter.** When a report is confirmed or rejected:
   - the reporter gets an email through the existing notification service,
     plus a live toast if they're online;
   - the scan page shows the report's status (open, confirmed, rejected) to
     its reporter.
   There's no notification inbox today, and this doesn't add one.
7. **Privacy.**
   - The privacy page says that confirmed reports can be used to train
     Verdyx's models, and that only derived features and the link (never the
     file or the page) are kept.
   - A team setting, and the same setting on personal accounts, switches this
     off: "Don't use our files to improve the models".
   - The choice is copied onto the scan when the scan is made, the way
     `share_files_with_virustotal` is copied to `submissions.may_upload_file`.
     Changing it later affects new scans only.
   - Guest scans can't be reported, because reporting needs a signed-in
     account, and they never produce examples.
   - When it's off, the report can still be confirmed (and the reporter told),
     but no example is saved.
   - **Deleting a scan, an account or a team deletes its saved examples and
     reports too.** This is the user's decision. Each export is rebuilt in
     full, so the next export leaves them out. The privacy page says so, and
     says that copies in exports already on the owner's Mac go away when the
     next export replaces them.

## Non-goals

- No change to bounty disputes.
- No automatic labels from feeds or other engines without a human confirming.
- No retraining on the server. Training stays manual and monthly.
- No family labels; that's the next piece of work.

## Anti-goals: it fails if…

- **An attacker can teach the model.** Nothing a reporter does changes a model
  until the owner confirms it. One account can have at most 20 open reports,
  and the same scan can be reported only once per account.
- **A customer's file leaves the server, or is kept past its retention.** Only
  the feature vector is stored, and only after confirmation. A held report
  doesn't extend retention.
- **Feedback inflates the quality gate.** Feedback examples never enter test,
  calib or valid.
- **A report on a file that's already deleted silently does nothing.** The
  review page says "file already deleted (after 30 days): confirming records
  the verdict but can't make a model example".

## Approaches considered

- **A. Report button and owner review queue (chosen).** Labels come from real
  mistakes, a human confirms each one, and it fits the existing admin page and
  notifications.
- **B. Reuse bounty disputes.** Rejected: they need a stake and are rarely
  opened, so they'd yield almost no labels.
- **C. Automatic labels when outside sources disagree with Verdyx**, e.g.
  MalwareBazaar lists a file that Verdyx called safe. Rejected as the label
  source, because no human checks it. These sources are shown to the reviewer
  as evidence instead.

## Decisions the user made

- Build analyst feedback first; family labels next.
- Only the owner confirms reports.
- Deleting a scan, account or team deletes the examples made from it.

## Calls I made (the user can override)

- Weight 5 for feedback examples, kept out of the test splits.
- Rate limits: 20 open reports per account, and one report per scan per
  account.
- Link examples are address-only. The page is usually gone by review time, and
  fetching it on the main VM would bypass the worker's safe fetcher.
- A team opt-out instead of an opt-in, with the privacy page updated before
  the feature is on.
- Training stays on the Mac, reading an exported file. No server training.
- The opt-out exists for teams and personal accounts and is copied onto each
  scan when it's made.
- The reporter is told by email, a live toast and a status on the scan page;
  no inbox.
- The newest 20% of confirmed examples are held out to score "Past mistakes"
  honestly.
- URL scans store the full redirect chain (up to 20 URLs).
- Feedback links whose domain is in the test, calib or valid split are dropped.

## Left to the builder

- Table and endpoint names, and the review page layout (it should match the
  existing admin page).
- How the gateway hands the stored file to the ML service for features. The
  file may be read from storage by the gateway or by the analysis engine.
- The exact wording of the notification and the privacy page change.
