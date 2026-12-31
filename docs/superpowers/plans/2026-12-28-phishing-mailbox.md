# Hosted Phishing Mailbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Give each team an address that scans forwarded emails and answers the reporter.

**Architecture:** A Cloudflare Email Worker posts raw mail to the gateway. `services/mailbox.rs` holds the pure rules and the reply worker, `handlers/mailbox.rs` the settings and intake routes. Scans reuse `insert_and_queue`, so alerts and SIEM need no change.

**Tech Stack:** Rust (axum, sqlx, mail-parser, lettre), Cloudflare Workers (plain JS), React.

**Spec:** docs/superpowers/specs/2026-12-28-phishing-mailbox-design.md

## Global Constraints

- Env: `REPORT_MAILBOX_KEY` (32+ characters, off when unset), `REPORT_MAILBOX_ADDRESS` (default `report@verdyx.dev`).
- Largest email: 25 MiB. Limits: 30 an hour per sender, 200 per team.
- Never call an email safe. Never put the reporter's address in scan metadata.

## Review Focus

- A forged `Authentication-Results` below Cloudflare's: ignored.
- Two `From` headers or two addresses in one: refused.
- The same message delivered twice, or a crash between claiming and scanning: one scan, never lost.
- A scan that fails or never finishes: the reporter is told, once.
- The person who turned the mailbox on has left the team: reports still work.

### Task 1: Rules
Files: `services/mailbox.rs`, `Cargo.toml` (mail-parser 0.11, already locked).
Produces: `new_key(team_name)`, `tag_of(recipient, base)`, `Inbound::read(raw, envelope_from)` with `from`, `verified`, `automatic`, `message_id`, `original()`, `compose_reply(...)`.
- [ ] Failing unit tests for each rule, implement, pass, commit.

### Task 2: Settings and intake
Files: migration `20261228000000_team_mailbox.sql`, `handlers/mailbox.rs`, `routes/v1.rs`.
Produces: `GET/PUT /orgs/{id}/mailbox`, `POST /orgs/{id}/mailbox/rotate`, `POST /mailbox/inbound`; tables `team_mailboxes`, `mailbox_reports`.
- [ ] Failing database tests (sender rules, repeats, limits, submitter), implement, pass, commit.

### Task 3: Replies
Files: `services/mailbox.rs`, `services/mailer.rs`, `main.rs`.
- [ ] Failing tests for claiming, waiting, giving up and wording, implement, pass, commit.

### Task 4: Email Worker
Files: `deploy/email-worker/`, `.github/workflows/frontend-ci.yml`.
- [ ] `node --test` for headers, permanent and temporary refusals; implement; commit.

### Task 5: Settings page and docs
Files: `team-mailbox.tsx`, `lib/mailbox.ts`, `teams.tsx`, `audit-log.tsx`, integration, privacy and env docs.
- [ ] vitest, tsc, lint; commit.
