import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { feedQuery, openFeed } from "@/lib/live-feed";

class FakeSocket {
  static all: FakeSocket[] = [];
  closed = false;
  onopen?: () => void;
  onclose?: () => void;
  onmessage?: (e: { data: string }) => void;
  constructor(public url: string) {
    FakeSocket.all.push(this);
  }
  close() {
    this.closed = true;
    this.onclose?.();
  }
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("WebSocket", FakeSocket);
  FakeSocket.all = [];
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("live feed", () => {
  it("connects signed out only for the scan on the page", () => {
    expect(feedQuery({ userId: null, checking: false })).toBeNull();
    expect(feedQuery({ userId: null, checking: false, submissionId: "abc" })).toBe("?submissionId=abc");
    expect(feedQuery({ userId: "alice", checking: false })).toBe("");
    expect(feedQuery({ userId: "alice", checking: false, submissionId: "abc" })).toBe("?submissionId=abc");
  });

  it("waits until it's known who is signed in", () => {
    expect(feedQuery({ userId: "cached", checking: true })).toBeNull();
    expect(feedQuery({ userId: null, checking: true, submissionId: "abc" })).toBeNull();
  });

  it("delivers messages, reconnects after a drop, and stops for good when closed", () => {
    const onMessage = vi.fn();
    const onConnected = vi.fn();
    const stop = openFeed("wss://api.example/ws", { onMessage, onConnected });
    const [first] = FakeSocket.all;
    first.onopen?.();
    first.onmessage?.({ data: "hello" });
    expect(onMessage).toHaveBeenCalledWith({ data: "hello" });

    first.close();
    expect(onConnected.mock.calls).toEqual([[true], [false]]);
    vi.advanceTimersByTime(1000);
    expect(FakeSocket.all.map((s) => s.url)).toEqual(["wss://api.example/ws", "wss://api.example/ws"]);

    stop();
    expect(FakeSocket.all[1].closed).toBe(true);
    vi.advanceTimersByTime(60_000);
    expect(FakeSocket.all).toHaveLength(2);
  });
});
