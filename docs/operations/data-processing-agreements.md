# Signing and keeping a data processing agreement

The text is at [verdyx.dev/dpa](https://verdyx.dev/dpa)
(`frontend/client/src/components/dpa-content.tsx`). It promises things the app
doesn't do by itself. This is the checklist for those.

## Before the first signature

- Have a lawyer read the agreement, above all liability, the EU clauses and how
  it treats the lookup services.
- Section 6 says every subprocessor is bound by contract. Accept or sign the
  data processing terms of Oracle, Cloudflare, GitHub, Brevo and Sentry, and
  keep a copy of each.

## When a customer signs

1. Check their side is complete: role, contact, and authority if EU or UK data
   is involved. Fill in ours, sign, and send it back.
2. Turn off model improvement for their team (section 2), including scans
   already made. On the server:

   ```sql
   -- verdyx_gateway; replace the id
   BEGIN;
   UPDATE organizations SET train_on_files = FALSE WHERE id = '<team id>';
   UPDATE submissions SET may_train = FALSE WHERE organization_id = '<team id>';
   COMMIT;
   ```
3. Save the signed PDF, and add the contact to the list used for breach and
   subprocessor notices.

## Before adding a subprocessor or lookup service

Email every contact on that list **at least 30 days before** it receives any
data, then add it to `frontend/client/src/lib/subprocessors.ts`.

## When a customer leaves

Within 30 days (section 9):

1. Ask whether they want their data returned. An owner or admin can download it
   under Teams → Plan and settings → Download team data. Uploaded files aren't in it.
2. Have an owner delete the team (Teams → Plan and settings → Delete team). That deletes
   its scans, results and files.
3. If any scans carried a bounty, they're kept: check whether they hold the
   customer's data, and settle those with them.
4. Confirm the deletion in writing. Backups expire on their own, and so does the
   activity log, which keeps who did what (including the addresses of people
   invited to the team) for up to a year.
