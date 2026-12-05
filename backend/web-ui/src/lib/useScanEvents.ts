import { useEffect, useRef, useState } from "react";
import { api, type ScanEvent } from "../api/client";

/**
 * Follow a scan's live events. Replays stored events first, then streams new
 * ones; on a dropped connection it reconnects from the last event it saw.
 * Returns the events so far and whether the stream has ended.
 */
export function useScanEvents(scanId: string, enabled: boolean) {
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [ended, setEnded] = useState(false);
  const lastSeq = useRef(0);

  useEffect(() => {
    if (!enabled) return;
    let source: EventSource | null = null;
    let closed = false;
    let retryTimer: number | undefined;

    const connect = () => {
      source = new EventSource(api.eventsUrl(scanId, lastSeq.current));
      source.onmessage = (e) => {
        const event = JSON.parse(e.data) as ScanEvent;
        lastSeq.current = event.seq;
        setEvents((prev) => [...prev, event]);
      };
      source.addEventListener("end", () => {
        closed = true;
        source?.close();
        setEnded(true);
      });
      source.onerror = () => {
        source?.close();
        if (!closed) retryTimer = window.setTimeout(connect, 2000);
      };
    };
    connect();
    return () => {
      closed = true;
      source?.close();
      window.clearTimeout(retryTimer);
    };
  }, [scanId, enabled]);

  return { events, ended };
}
