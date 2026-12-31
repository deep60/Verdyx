import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import worker, { MAX_BYTES } from "../src/index.js";

const env = { API_URL: "https://api.example", REPORT_MAILBOX_KEY: "k".repeat(32) };
const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

function mail(over = {}) {
  const m = {
    from: "ada@acme.example",
    to: "report+acme-abcd2345@verdyx.dev",
    raw: new Response("From: ada@acme.example\r\n\r\nHi").body,
    rawSize: 28,
    rejected: null,
    setReject(reason) {
      m.rejected = reason;
    },
    ...over,
  };
  return m;
}

function answer(status, body) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, ...init });
    return new Response(body === undefined ? null : JSON.stringify(body), { status });
  };
  return calls;
}

test("hands the raw email to the API", async () => {
  const calls = answer(200, { accepted: true });
  const m = mail({ from: "zoë@acme.example" });
  await worker.email(m, env);
  assert.equal(m.rejected, null);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://api.example/api/v1/mailbox/inbound");
  assert.equal(calls[0].headers["X-Verdyx-Mailbox-Key"], env.REPORT_MAILBOX_KEY);
  assert.equal(calls[0].headers["X-Verdyx-Recipient"], "report%2Bacme-abcd2345%40verdyx.dev");
  assert.equal(decodeURIComponent(calls[0].headers["X-Verdyx-Sender"]), "zoë@acme.example");
  assert.equal(new TextDecoder().decode(calls[0].body), "From: ada@acme.example\r\n\r\nHi");
});

test("bounces what will never be taken, saying why", async () => {
  answer(422, { error: "this address doesn't take mail from you" });
  const m = mail();
  await worker.email(m, env);
  assert.equal(m.rejected, "this address doesn't take mail from you");
});

test("asks for another try when the API can't take it now", async () => {
  for (const status of [401, 404, 429, 500, 503]) {
    answer(status, { error: "x" });
    const m = mail();
    await assert.rejects(() => worker.email(m, env), new RegExp(String(status)));
    assert.equal(m.rejected, null);
  }
});

test("bounces an oversized email without sending it", async () => {
  const calls = answer(200, {});
  const m = mail({ rawSize: MAX_BYTES + 1 });
  await worker.email(m, env);
  assert.match(m.rejected, /25 MB/);
  assert.equal(calls.length, 0);
});
