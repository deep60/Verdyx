// Verdyx's phishing mailbox: hands each email sent to report+<team>@verdyx.dev
// to the API, which decides whether to take it. See ../README.md.

/** The largest email the API takes, which is also Cloudflare's limit. */
export const MAX_BYTES = 25 * 1024 * 1024;

export default {
  async email(message, env) {
    if (message.rawSize > MAX_BYTES) {
      message.setReject("The email is larger than 25 MB");
      return;
    }
    const response = await fetch(`${env.API_URL}/api/v1/mailbox/inbound`, {
      method: "POST",
      headers: {
        "Content-Type": "message/rfc822",
        "X-Verdyx-Mailbox-Key": env.REPORT_MAILBOX_KEY,
        // Encoded: an address may hold characters a header can't.
        "X-Verdyx-Recipient": encodeURIComponent(message.to),
        "X-Verdyx-Sender": encodeURIComponent(message.from),
      },
      body: await new Response(message.raw).arrayBuffer(),
    });
    if (response.ok) return;
    if (response.status === 422) {
      // It will never be taken, so bounce it, saying why.
      const answer = await response.json().catch(() => ({}));
      message.setReject(answer.error || "This address doesn't take mail from you");
      return;
    }
    // Anything else may pass later. Throwing makes Cloudflare answer with a
    // temporary error, and the sending server tries again.
    throw new Error(`Verdyx answered ${response.status}`);
  },
};
