/**
 * What to ask the live feed for, or null to stay disconnected.
 *
 * Signed in, it sends the scans you may see. Signed out it answers only for a
 * scan you name, so there is nothing to connect for on any other page.
 */
export function feedQuery(who: {
  userId: string | null;
  /** The session is still being checked, so `userId` may be out of date. */
  checking: boolean;
  submissionId?: string;
}): string | null {
  if (who.checking) return null;
  if (who.submissionId) return `?submissionId=${encodeURIComponent(who.submissionId)}`;
  return who.userId ? "" : null;
}

/** Opens the feed and keeps it open until the returned function is called. */
export function openFeed(
  url: string,
  on: { onMessage: (event: MessageEvent) => void; onConnected: (connected: boolean) => void },
): () => void {
  let socket: WebSocket;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let attempts = 0;
  let stopped = false;

  const connect = () => {
    socket = new WebSocket(url);
    socket.onopen = () => {
      if (stopped) return;
      attempts = 0;
      on.onConnected(true);
    };
    socket.onclose = () => {
      if (stopped) return;
      on.onConnected(false);
      // Exponential backoff capped at 30s.
      timer = setTimeout(connect, Math.min(1000 * 2 ** attempts, 30000));
      attempts += 1;
    };
    socket.onerror = () => socket.close();
    socket.onmessage = (event) => {
      if (!stopped) on.onMessage(event);
    };
  };
  connect();

  return () => {
    stopped = true;
    clearTimeout(timer);
    socket.close();
  };
}
