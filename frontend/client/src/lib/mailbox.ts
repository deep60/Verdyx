// The team's phishing mailbox: types and wording for the team's Phishing
// mailbox tab.

export type Tone = "danger" | "warning" | "ok" | "muted";

export interface MailboxReport {
  submissionId: string;
  reporter: string;
  senderVerified: boolean;
  reply: "none" | "waiting" | "sent" | "failed";
  receivedAt: string;
  name: string | null;
  status: string;
  verdict: string | null;
}

export interface TeamMailboxData {
  /** Whether this server takes reported emails at all. */
  available: boolean;
  canReply: boolean;
  /** Null until it's turned on for the first time. */
  address: string | null;
  enabled: boolean;
  replies: boolean;
  /** The team's proven domains. */
  domains: string[];
  reports: MailboxReport[];
}

export function reportStatus(r: MailboxReport): { text: string; tone: Tone } {
  if (r.status === "failed") return { text: "Couldn't scan it", tone: "warning" };
  if (r.status !== "completed") return { text: "Scanning", tone: "muted" };
  switch (r.verdict) {
    case "malicious":
      return { text: "Malicious", tone: "danger" };
    case "suspicious":
      return { text: "Suspicious", tone: "warning" };
    case "benign":
    case "clean":
      return { text: "Nothing found", tone: "ok" };
    default:
      return { text: "No verdict", tone: "muted" };
  }
}

export function replyText(r: MailboxReport): string {
  switch (r.reply) {
    case "sent":
      return "Reply sent";
    case "waiting":
      return "Reply when it's done";
    case "failed":
      return "Reply couldn't be delivered";
    default:
      return r.senderVerified ? "" : "No reply: sender not proven";
  }
}

export function whoCanReport(domains: string[]): string {
  const members = "eam members, from the address they sign in with";
  if (domains.length === 0) {
    return `T${members}, can report. To let everyone in your company report, prove your email domain in the Sign-in tab.`;
  }
  return `Anyone at ${domains.join(" or ")}, and t${members}, can report. Mail from anyone else is refused.`;
}
