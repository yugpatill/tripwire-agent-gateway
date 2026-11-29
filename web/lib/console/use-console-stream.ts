"use client";

import { useEffect, useRef, useState } from "react";

import { WS_URL } from "@/lib/api/config";
import { DEMO } from "@/lib/demo/config";
import { connectWs, type WsStatus } from "@/lib/ws";

export interface ConsoleMessage {
  type: string;
  [key: string]: unknown;
}

/**
 * The console's live feed (WS /v1/stream, session cookie), with auto reconnect.
 * The recorded demo has no feed: status stays "closed" and nothing connects.
 */
export function useConsoleStream(onMessage: (m: ConsoleMessage) => void, enabled = true) {
  const [status, setStatus] = useState<WsStatus>(DEMO ? "closed" : "connecting");
  const handler = useRef(onMessage);
  useEffect(() => {
    handler.current = onMessage;
  }, [onMessage]);
  useEffect(() => {
    if (!enabled || DEMO) return;
    return connectWs<ConsoleMessage>(`${WS_URL}/v1/stream`, {
      onMessage: (m) => handler.current(m),
      onStatus: setStatus,
    });
  }, [enabled]);
  return status;
}
