"use client";

import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";

import { WS_URL } from "@/lib/api/config";
import { DEMO } from "@/lib/demo/config";
import { demoRun } from "@/lib/demo/gateway";
import { connectWs, type WsStatus } from "@/lib/ws";

import { fetchRun } from "./api";
import type { RunEvent } from "./types";

// Same pacing as the gateway's replay stream (api/playground.py, MAX_REPLAY_GAP_S).
const MIN_GAP_MS = 50;
const MAX_GAP_MS = 600;

/**
 * Plays a recorded run in the browser at its recorded pace (the static demo has
 * no gateway to stream from). Returns a cancel function.
 */
function playRecorded(
  runId: string,
  onEvent: (ev: RunEvent) => void,
  onStatus: (s: WsStatus) => void,
): () => void {
  const timers: ReturnType<typeof setTimeout>[] = [];
  let stopped = false;
  onStatus("connecting");
  demoRun(runId)
    .then((rec) => {
      if (stopped) return;
      onStatus("open");
      const evs = ((rec as { events?: RunEvent[] }).events ?? []).slice().sort((a, b) => a.seq - b.seq);
      let at = 0;
      let last = 0;
      for (const ev of evs) {
        const gap = (ev.t_ms ?? last) - last;
        at += Math.min(Math.max(gap, MIN_GAP_MS), MAX_GAP_MS);
        last = ev.t_ms ?? last;
        timers.push(setTimeout(() => onEvent(ev), at));
      }
      timers.push(setTimeout(() => onStatus("closed"), at + 10));
    })
    .catch(() => onStatus("closed"));
  return () => {
    stopped = true;
    timers.forEach(clearTimeout);
  };
}

/**
 * Streams a run's events over the gateway WebSocket (live runs as they happen,
 * stored runs and replays paced like the original), deduped by `seq`, then loads
 * the full run record once the run is complete. In the recorded demo the run is
 * played from the snapshot at the same pace.
 */
export function useRunStream(runId: string) {
  const [generation, setGeneration] = useState(0);
  // Events belong to one stream (run + replay count); a new stream starts empty.
  const key = `${runId}#${generation}`;
  const [stream, setStream] = useState<{ key: string; events: RunEvent[] }>({ key, events: [] });
  const [status, setStatus] = useState<WsStatus>("connecting");
  const seen = useRef(new Set<number>());
  const done = useRef(false);
  const events = stream.key === key ? stream.events : [];

  useEffect(() => {
    seen.current = new Set();
    done.current = false;
    const onMessage = (ev: RunEvent) => {
      if (seen.current.has(ev.seq)) return;
      seen.current.add(ev.seq);
      if (ev.type === "run.completed") done.current = true;
      setStream((prev) => ({
        key,
        events: [...(prev.key === key ? prev.events : []), ev].sort((a, b) => a.seq - b.seq),
      }));
    };
    if (DEMO) return playRecorded(runId, onMessage, setStatus);
    const stop = connectWs<RunEvent>(
      `${WS_URL}/v1/playground/runs/${encodeURIComponent(runId)}/stream`,
      { onMessage, onStatus: setStatus, shouldReconnect: () => !done.current },
    );
    return stop;
  }, [runId, key]);

  const complete = events.some((e) => e.type === "run.completed");
  const record = useQuery({
    queryKey: ["playground-run", runId],
    queryFn: () => fetchRun(runId),
    enabled: complete,
    staleTime: Infinity,
  });

  const replay = useCallback(() => setGeneration((g) => g + 1), []);
  return { events, status, complete, record: record.data, replay };
}
