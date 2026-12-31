import { useEffect, useRef, useState } from "react";
import { useAuth } from "@/contexts/auth-context";
import { webSocketUrl } from "@/lib/api-origin";
import { feedQuery, openFeed } from "@/lib/live-feed";

interface WebSocketMessage {
  type: string;
  data: unknown;
}

/**
 * Live updates for the scans you may see, or for `submissionId` alone.
 *
 * - Keeps the latest `onMessage` callback in a ref so the socket is NOT torn
 *   down and recreated on every render (consumers can pass inline arrows).
 * - Reconnects when the connection drops, and when someone signs in or out:
 *   the gateway decides what to send by who opened the connection.
 */
export function useWebSocket(onMessage?: (message: WebSocketMessage) => void, submissionId?: string) {
  const { user, isLoading } = useAuth();
  const userId = user?.id ?? null;
  const query = feedQuery({ userId, checking: isLoading, submissionId });

  const [isConnected, setIsConnected] = useState(false);
  const [lastMessage, setLastMessage] = useState<MessageEvent | null>(null);

  // Always point at the freshest callback without re-running the connect effect.
  const onMessageRef = useRef(onMessage);
  useEffect(() => {
    onMessageRef.current = onMessage;
  }, [onMessage]);

  useEffect(() => {
    if (query === null) return;
    const stop = openFeed(webSocketUrl() + query, {
      onConnected: setIsConnected,
      onMessage: (event) => {
        setLastMessage(event);
        try {
          onMessageRef.current?.(JSON.parse(event.data));
        } catch (error) {
          console.error("Failed to parse WebSocket message:", error);
        }
      },
    });
    return () => {
      stop();
      setIsConnected(false);
    };
  }, [query, userId]);

  return { isConnected, lastMessage };
}
