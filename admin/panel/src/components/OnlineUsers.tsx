/** Online users from user_activity, with an admin-set presence window. */

import { useEffect, useRef, useState } from "react";
import type { ActivityRow, AdminSession, BlockedRow } from "../types";
import { fetchActivity, fetchOnlineWindow, setOnlineWindow, subscribeRealtime } from "../lib/api";
import { relativeTime } from "../lib/format";

interface Props {
  session: AdminSession;
  onOpenUser: (ip: string) => void;
  blockedIps: Record<string, BlockedRow>;
  onBlockUser: (ip: string, user: string | null) => void;
  onUnblockUser: (ip: string, user: string | null) => Promise<void>;
  busyBlockIp: string | null;
}

const WINDOW_CHOICES = [2, 5, 10, 15, 30, 60];

export function OnlineUsers({
  session,
  onOpenUser,
  blockedIps,
  onBlockUser,
  onUnblockUser,
  busyBlockIp,
}: Props) {
  const [windowMinutes, setWindowMinutes] = useState(5);
  const [rows, setRows] = useState<ActivityRow[]>([]);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const windowRef = useRef(windowMinutes);
  windowRef.current = windowMinutes;

  async function load(minutes: number) {
    try {
      setRows(await fetchActivity(minutes));
      setError("");
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    }
  }

  useEffect(() => {
    void fetchOnlineWindow()
      .then((minutes) => {
        setWindowMinutes(minutes);
        return load(minutes);
      })
      .catch((exc: unknown) => setError(exc instanceof Error ? exc.message : String(exc)));
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => void load(windowRef.current), 20_000);
    let unsubscribe: (() => void) | null = null;
    try {
      unsubscribe = subscribeRealtime({
        onRequest: () => undefined,
        onFlag: () => undefined,
        onActivity: (row) => {
          const since = Date.now() - windowRef.current * 60_000;
          if (new Date(row.last_seen).getTime() < since) return;
          setRows((current) => {
            const index = current.findIndex((item) => item.ip === row.ip);
            const next = index === -1 ? [row, ...current] : current.map((item, i) => (i === index ? row : item));
            next.sort((a, b) => (a.last_seen < b.last_seen ? 1 : -1));
            return next;
          });
        },
      });
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    }
    return () => {
      window.clearInterval(timer);
      unsubscribe?.();
    };
  }, []);

  async function chooseWindow(minutes: number) {
    setSaving(true);
    try {
      await setOnlineWindow(minutes, session);
      setWindowMinutes(minutes);
      await load(minutes);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="panel">
      <header className="panel-head">
        <div>
          <h2>Online users</h2>
          <p className="muted">
            {rows.length} active in the last {windowMinutes} min · presence comes from gateway activity
          </p>
        </div>
        <label className="inline">
          Window
          <select
            value={windowMinutes}
            onChange={(event) => void chooseWindow(Number(event.target.value))}
            disabled={saving}
          >
            {WINDOW_CHOICES.map((choice) => (
              <option key={choice} value={choice}>
                {choice} min
              </option>
            ))}
          </select>
        </label>
      </header>
      {error && <p className="error">{error}</p>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>IP</th>
              <th>User</th>
              <th>Status</th>
              <th>Last host</th>
              <th>Last verdict</th>
              <th>Last seen</th>
              <th>Requests</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const isIpBlocked = Boolean(blockedIps[row.ip]);
              return (
                <tr key={row.ip} className={isIpBlocked ? "row-block" : ""}>
                  <td className="mono">{row.ip}</td>
                  <td>{row.user ?? "unmapped"}</td>
                  <td>
                    {isIpBlocked ? (
                      <span className="badge v-block">Blocked</span>
                    ) : (
                      <span className="badge v-allow">Active</span>
                    )}
                  </td>
                  <td>{row.last_host ?? "—"}</td>
                  <td>{row.last_verdict ?? "—"}</td>
                  <td>{relativeTime(row.last_seen)}</td>
                  <td>{row.request_count}</td>
                  <td className="actions-cell">
                    <button type="button" className="link" onClick={() => onOpenUser(row.ip)}>
                      History
                    </button>
                    {isIpBlocked ? (
                      <button
                        type="button"
                        className="secondary small-btn"
                        disabled={busyBlockIp === row.ip}
                        onClick={() => void onUnblockUser(row.ip, row.user)}
                      >
                        {busyBlockIp === row.ip ? "Unblocking…" : "Unblock"}
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="danger small-btn"
                        onClick={() => onBlockUser(row.ip, row.user)}
                      >
                        Block
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
            {rows.length === 0 && (
              <tr>
                <td colSpan={8} className="muted center">
                  Nobody active in this window.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
