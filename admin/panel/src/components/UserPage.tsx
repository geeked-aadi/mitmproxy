/** User page: IP history, bad-credit timeline, flags, block controls, notes. */

import { useEffect, useState } from "react";
import type { ActivityRow, AdminSession, BlockedRow, CreditEvent, FlagRow, RequestRow } from "../types";
import {
  blockUser,
  fetchActivity,
  fetchBlocked,
  fetchCreditForIp,
  fetchFlagsForIp,
  fetchRequestsForIp,
  fetchUser,
  saveUserNotes,
  unblockUser,
} from "../lib/api";
import { formatTs, relativeTime, shortHash, verdictText } from "../lib/format";
import { verdictClass } from "../lib/api";

interface Props {
  ip: string;
  session: AdminSession;
  onClose: () => void;
  onSelectRequest: (row: RequestRow) => void;
  onBlockChanged?: (ip: string, row: BlockedRow | null) => void;
}

const HISTORY_LIMIT = 100;

export function UserPage({ ip, session, onClose, onSelectRequest, onBlockChanged }: Props) {
  const [name, setName] = useState<string | null>(null);
  const [notes, setNotes] = useState("");
  const [savedNotes, setSavedNotes] = useState("");
  const [requests, setRequests] = useState<RequestRow[]>([]);
  const [flags, setFlags] = useState<FlagRow[]>([]);
  const [credit, setCredit] = useState<CreditEvent[]>([]);
  const [activity, setActivity] = useState<ActivityRow[]>([]);
  const [blocked, setBlocked] = useState<BlockedRow | null>(null);
  const [blockReason, setBlockReason] = useState("blocked by administrator");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [user, reqs, flagRows, creditRows, allBlocked] = await Promise.all([
          fetchUser(ip),
          fetchRequestsForIp(ip, HISTORY_LIMIT),
          fetchFlagsForIp(ip, HISTORY_LIMIT),
          fetchCreditForIp(ip, HISTORY_LIMIT),
          fetchBlocked(),
        ]);
        const windowMinutes = 5;
        const activityRows = await fetchActivity(windowMinutes);
        if (!active) return;
        setName(user?.user_name ?? null);
        setNotes(user?.notes ?? "");
        setSavedNotes(user?.notes ?? "");
        setRequests(reqs);
        setFlags(flagRows);
        setCredit(creditRows);
        setActivity(activityRows.filter((row) => row.ip === ip));
        setBlocked(allBlocked.find((row) => row.ip === ip) ?? null);
        setError("");
      } catch (exc) {
        if (active) setError(exc instanceof Error ? exc.message : String(exc));
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [ip]);

  async function toggleBlock() {
    setBusy(true);
    setError("");
    try {
      if (blocked) {
        await unblockUser(session, ip, name, "unblocked from user page");
        setBlocked(null);
        onBlockChanged?.(ip, null);
      } else {
        await blockUser(session, ip, name, blockReason, "");
        const nextRow: BlockedRow = {
          ip,
          user: name,
          reason: blockReason,
          active: true,
          blocked_by: session.userId,
          blocked_at: new Date().toISOString(),
          unblocked_by: null,
          unblocked_at: null,
          notes: "",
        };
        setBlocked(nextRow);
        onBlockChanged?.(ip, nextRow);
      }
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setBusy(false);
    }
  }

  async function saveNotes() {
    setBusy(true);
    try {
      await saveUserNotes(session, ip, notes);
      setSavedNotes(notes);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setBusy(false);
    }
  }

  const totalCredit = credit.length ? credit[0].total_after : 0;

  return (
    <aside className="detail user-page">
      <header className="panel-head">
        <div>
          <h2>{name ?? "Unmapped user"}</h2>
          <p className="muted">
            {ip} · {requests.length} recent requests · bad credit {totalCredit}
          </p>
        </div>
        <button type="button" className="secondary" onClick={onClose}>
          Close
        </button>
      </header>

      {error && <p className="error">{error}</p>}

      <section className="block">
        <h3>Access</h3>
        <p>
          {blocked ? (
            <>
              <span className="badge v-block">blocked</span> since {formatTs(blocked.blocked_at)} — {blocked.reason}
            </>
          ) : (
            <span className="badge v-allow">not blocked</span>
          )}
        </p>
        {!blocked && (
          <label className="inline">
            Reason
            <input value={blockReason} onChange={(event) => setBlockReason(event.target.value)} />
          </label>
        )}
        <button type="button" className={blocked ? "secondary" : "danger"} onClick={() => void toggleBlock()} disabled={busy}>
          {blocked ? "Unblock this IP" : "Block this IP"}
        </button>
        <p className="muted small">
          Blocked users receive a structured synthetic block reply on prompt requests instead of reaching AI providers
          (applied immediately via Realtime or within one poll interval).
        </p>
      </section>

      <section className="block">
        <h3>Notes</h3>
        <textarea value={notes} rows={3} onChange={(event) => setNotes(event.target.value)} />
        <button type="button" className="secondary" onClick={() => void saveNotes()} disabled={busy || notes === savedNotes}>
          Save notes
        </button>
      </section>

      <section className="block">
        <h3>IP history</h3>
        {activity.length === 0 ? (
          <p className="muted">No recent activity for this IP.</p>
        ) : (
          <ul className="plain">
            {activity.map((row) => (
              <li key={row.ip}>
                <span className="mono">{row.ip}</span> · last seen {relativeTime(row.last_seen)} · {row.last_host ?? "—"} ·
                {" "}
                {row.request_count} requests
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="block">
        <h3>Bad-credit timeline</h3>
        {credit.length === 0 ? (
          <p className="muted">No credit changes.</p>
        ) : (
          <ul className="plain">
            {credit.map((event) => (
              <li key={event.id}>
                {formatTs(event.ts)} ·{" "}
                <strong>{event.delta >= 0 ? `+${event.delta}` : event.delta}</strong> → {event.total_after} ·{" "}
                {event.severity} · <span className="muted">{event.reason}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="block">
        <h3>Flagged requests</h3>
        {flags.length === 0 ? (
          <p className="muted">No flags.</p>
        ) : (
          <ul className="plain">
            {flags.slice(0, 20).map((flag) => {
              const request = requests.find((row) => row.request_id === flag.request_id);
              return (
                <li key={flag.id}>
                  {formatTs(flag.ts)} ·{" "}
                  <span className={`badge ${verdictClass(flag.verdict)}`}>{verdictText(flag.verdict)}</span> ·{" "}
                  {flag.reason}
                  {request && (
                    <button type="button" className="link" onClick={() => onSelectRequest(request)}>
                      detail
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section className="block">
        <h3>Recent requests</h3>
        <ul className="plain">
          {requests.slice(0, 20).map((row) => (
            <li key={row.request_id}>
              {formatTs(row.ts)} ·{" "}
              <span className={`badge ${verdictClass(row.verdict)}`}>{verdictText(row.verdict)}</span> · {row.host} ·{" "}
              {row.file ? row.file.name : row.kind} · <span className="mono small">{shortHash(row.audit_hash)}</span>
              <button type="button" className="link" onClick={() => onSelectRequest(row)}>
                detail
              </button>
            </li>
          ))}
        </ul>
      </section>
    </aside>
  );
}
