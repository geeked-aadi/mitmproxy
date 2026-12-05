/** Recent-then-realtime request feed. */

import { useCallback, useEffect, useRef, useState } from "react";
import { fetchRecent, subscribeRealtime } from "../lib/api";
import { isCompleteRequest, matchesClassifierFilter } from "../lib/format";
import { POLL_FALLBACK_MS } from "../lib/supabase";
import type { RequestFilters, RequestRow } from "../types";
import { EMPTY_FILTERS } from "../types";

export interface FeedState {
  rows: RequestRow[];
  loading: boolean;
  error: string;
  live: boolean;
  lastEventAt: string | null;
  refresh: () => Promise<void>;
}

const MAX_ROWS = 1000;

function matchesFilters(row: RequestRow, filters: RequestFilters): boolean {
  if (!isCompleteRequest(row)) return false;
  if (!matchesClassifierFilter(row, filters.classifier)) return false;
  if (filters.ip && !row.client_ip.toLowerCase().includes(filters.ip.toLowerCase())) return false;
  if (filters.user && !(row.user ?? "").toLowerCase().includes(filters.user.toLowerCase())) return false;
  if (filters.host && !row.host.toLowerCase().includes(filters.host.toLowerCase())) return false;
  if (filters.kind && row.kind !== filters.kind) return false;
  if (filters.verdict && row.verdict !== filters.verdict) return false;
  if (filters.dateFrom && new Date(row.ts) < new Date(filters.dateFrom)) return false;
  if (filters.dateTo && new Date(row.ts) > new Date(filters.dateTo)) return false;
  if (filters.hash && row.file?.sha256 !== filters.hash.toLowerCase()) return false;
  return true;
}

/**
 * Loads recent history with a normal query, then prepends realtime inserts.
 * Filters are re-applied client-side so the live feed obeys the current view.
 * If Realtime drops, a slow poll keeps the table current; the header shows which
 * mode is active so nobody mistakes a fallback for a live feed.
 */
export function useRequestFeed(filters: RequestFilters = EMPTY_FILTERS, enabled = true): FeedState {
  const [rows, setRows] = useState<RequestRow[]>([]);
  const [loading, setLoading] = useState(enabled);
  const [error, setError] = useState("");
  const [live, setLive] = useState(false);
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);
  const filtersRef = useRef(filters);
  filtersRef.current = filters;

  const refresh = useCallback(async () => {
    if (!enabled) return;
    setLoading(true);
    try {
      const next = await fetchRecent(filtersRef.current);
      setRows(next);
      setError("");
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setLoading(false);
    }
  }, [enabled]);

  useEffect(() => {
    if (!enabled) {
      setRows([]);
      setLoading(false);
      setError("");
      setLive(false);
      return;
    }
    void refresh();
  }, [enabled, refresh, filters.ip, filters.user, filters.host, filters.kind, filters.verdict, filters.classifier, filters.dateFrom, filters.dateTo, filters.hash]);

  useEffect(() => {
    if (!enabled) return;
    let active = true;
    let unsubscribe: (() => void) | null = null;
    let pollTimer: number | null = null;

    const startPolling = () => {
      if (pollTimer !== null) return;
      pollTimer = window.setInterval(() => void refresh(), POLL_FALLBACK_MS);
    };
    const stopPolling = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const upsert = (row: RequestRow) => {
      if (!matchesFilters(row, filtersRef.current)) return;
      setRows((current) => {
        const index = current.findIndex((item) => item.request_id === row.request_id);
        const next = index === -1 ? [row, ...current] : current.map((item, i) => (i === index ? row : item));
        next.sort((a, b) => (a.ts < b.ts ? 1 : -1));
        return next.slice(0, MAX_ROWS);
      });
      setLastEventAt(new Date().toISOString());
    };

    try {
      unsubscribe = subscribeRealtime({
        onRequest: upsert,
        onFlag: () => undefined,
        onActivity: () => undefined,
        onStatus: (status) => {
          if (!active) return;
          const subscribed = status === "SUBSCRIBED";
          setLive(subscribed);
          if (subscribed) stopPolling();
          else startPolling();
        },
      });
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
      startPolling();
    }

    return () => {
      active = false;
      stopPolling();
      unsubscribe?.();
    };
  }, [enabled, refresh]);

  return { rows, loading, error, live, lastEventAt, refresh };
}
