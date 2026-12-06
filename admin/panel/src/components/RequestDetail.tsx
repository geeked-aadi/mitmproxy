/** Request detail: reason, signal shares, excerpt, synthetic text. */

import { useEffect, useState } from "react";
import type { AdminSession, BlockedRow, FlagRow, RequestRow } from "../types";
import { actionLabel, formatBytes, formatTs, percent, shortHash } from "../lib/format";
import { fetchFlagsForIp, logAdminAction, verdictClass } from "../lib/api";

interface Props {
  row: RequestRow;
  session: AdminSession;
  blockedRow?: BlockedRow | null;
  busyBlock?: boolean;
  onBlockUser: (ip: string, user: string | null, suggestedReason?: string) => void;
  onUnblockUser: (ip: string, user: string | null) => Promise<void>;
  onClose: () => void;
  onOpenUser: (ip: string) => void;
}

/**
 * Flagged content is sensitive: opening a FLAG/BLOCK detail writes a
 * `view_flag` row, and revealing the excerpt or synthetic text writes
 * `view_excerpt` / `view_synthetic` before the text is shown.
 */
export function RequestDetail({
  row,
  session,
  blockedRow,
  busyBlock = false,
  onBlockUser,
  onUnblockUser,
  onClose,
  onOpenUser,
}: Props) {
  const [flag, setFlag] = useState<FlagRow | null>(null);
  const [showExcerpt, setShowExcerpt] = useState(false);
  const [showSynthetic, setShowSynthetic] = useState(false);

  const flagged = row.verdict !== "ALLOW";

  useEffect(() => {
    setShowExcerpt(false);
    setShowSynthetic(false);
    setFlag(null);
    if (!flagged) return;
    void logAdminAction(session, "view_flag", {
      targetIp: row.client_ip,
      targetUser: row.user,
      requestId: row.request_id,
    });
    let active = true;
    fetchFlagsForIp(row.client_ip, 50)
      .then((flags) => {
        if (active) setFlag(flags.find((item) => item.request_id === row.request_id) ?? null);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [flagged, row.client_ip, row.request_id, row.user, session]);

  async function revealExcerpt() {
    setShowExcerpt(true);
    await logAdminAction(session, "view_excerpt", {
      targetIp: row.client_ip,
      requestId: row.request_id,
      note: "excerpt revealed",
    });
  }

  async function revealSynthetic() {
    setShowSynthetic(true);
    await logAdminAction(session, "view_synthetic", {
      targetIp: row.client_ip,
      requestId: row.request_id,
      note: "synthetic text revealed",
    });
  }

  return (
    <aside className="detail">
      <header className="panel-head">
        <div>
          <h2>Request {row.request_id.slice(0, 12)}…</h2>
          <p className="muted">
            {formatTs(row.ts)} · {row.host} ({row.site}) · {row.mode}
          </p>
        </div>
        <button type="button" className="secondary" onClick={onClose}>
          Close
        </button>
      </header>

      <section className="block">
        <h3>Client &amp; Access Control</h3>
        <div className="detail-user-row">
          <div>
            <div className="mono">{row.client_ip}</div>
            <div>
              <button type="button" className="link" onClick={() => onOpenUser(row.client_ip)}>
                {row.user ?? "unmapped"} (view history)
              </button>{" "}
              {blockedRow && <span className="badge v-block">BLOCKED</span>}
            </div>
            {blockedRow && <div className="muted small">Block reason: {blockedRow.reason}</div>}
          </div>
          <div>
            {blockedRow ? (
              <button
                type="button"
                className="secondary"
                disabled={busyBlock}
                onClick={() => void onUnblockUser(row.client_ip, row.user)}
              >
                {busyBlock ? "Unblocking…" : "Unblock User"}
              </button>
            ) : (
              <button
                type="button"
                className="danger"
                onClick={() =>
                  onBlockUser(row.client_ip, row.user, flagged ? row.reason : undefined)
                }
              >
                Block User
              </button>
            )}
          </div>
        </div>
      </section>

      <section className="block">
        <h3>Summary &amp; Detection</h3>
        <dl className="kv">
          <dt>Verdict</dt>
          <dd>
            <span className={`badge ${verdictClass(row.verdict)}`}>{row.verdict}</span> ·{" "}
            {actionLabel(row.action)}
          </dd>
          <dt>Request type</dt>
          <dd className="mono">{row.kind}</dd>
          <dt>Score / trust</dt>
          <dd className="mono">
            {row.score.toFixed(3)} / {row.trust.toFixed(2)}
          </dd>
          <dt>Tiers</dt>
          <dd className="mono">
            tier0 {row.tier0.hit ? `HIT (${row.tier0.rules.join(", ")})` : "clean"} · tier1{" "}
            {row.tier1 == null ? "—" : row.tier1.toFixed(3)} · tier2{" "}
            {row.tier2 == null ? "—" : row.tier2.toFixed(3)}
          </dd>
          <dt>Latency</dt>
          <dd>{row.latency_ms == null ? "—" : `${row.latency_ms.toFixed(1)} ms`}</dd>
          <dt>Bad credit</dt>
          <dd className="mono">
            {row.bad_credit}
            {row.bad_credit_delta ? ` (+${row.bad_credit_delta})` : ""}
          </dd>
          <dt>Flags &amp; State</dt>
          <dd className="pill-row">
            {row.degraded && <span className="pill pill-degraded">degraded</span>}
            {row.partially_scanned && <span className="pill pill-warn">partially_scanned</span>}
            {(row.flags ?? []).map((flag) => (
              <span key={flag} className="pill pill-flag mono">
                {flag}
              </span>
            ))}
            {!row.degraded && !row.partially_scanned && !(row.flags?.length) && "—"}
          </dd>
          <dt>File</dt>
          <dd>
            {row.file ? (
              <>
                {row.file.name} · {row.file.mime} · {formatBytes(row.file.size)}
                <div className="mono small">{row.file.sha256}</div>
              </>
            ) : (
              "—"
            )}
          </dd>
          <dt>Audit hash</dt>
          <dd className="mono small" title={`prev ${row.prev_hash}`}>
            {shortHash(row.audit_hash)}
          </dd>
        </dl>
      </section>

      <section className="block">
        <h3>Reason</h3>
        <p>{row.reason}</p>
      </section>

      <section className="block">
        <h3>Signal shares</h3>
        {row.signals.length === 0 && <p className="muted">No signals.</p>}
        {row.signals.map((signal) => (
          <div key={signal.name} className="signal-bar">
            <span>{signal.name}</span>
            <div className="bar">
              <div style={{ width: `${Math.min(100, signal.share * 100)}%` }} />
            </div>
            <span className="muted">{percent(signal.share)}</span>
          </div>
        ))}
      </section>

      {row.tier1_detail && (
        <section className="block">
          <h3>Tier 1/2 Detail</h3>
          <p className="muted small">
            Stability: <span className="mono">{row.tier1_detail.stable === false ? "UNSTABLE" : "stable"}</span>
            {row.tier1_detail.variants?.length ? ` · ${row.tier1_detail.variants.length} variant(s)` : ""}
          </p>
          {(row.tier1_detail.segments ?? []).length > 0 && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Segment</th>
                    <th>Score</th>
                    <th>Max</th>
                    <th>Lang</th>
                    <th>Tokens</th>
                  </tr>
                </thead>
                <tbody>
                  {(row.tier1_detail.segments ?? []).map((seg, idx) => (
                    <tr key={`${seg.segment ?? idx}`}>
                      <td className="mono">{seg.segment ?? "—"}</td>
                      <td className="mono">
                        {typeof seg.aggregated_score === "number" ? seg.aggregated_score.toFixed(3) : "—"}
                      </td>
                      <td className="mono">
                        {typeof seg.max_score === "number" ? seg.max_score.toFixed(3) : "—"}
                      </td>
                      <td className="mono">{seg.language ?? "—"}</td>
                      <td className="mono">{seg.token_count ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {flagged && (
        <section className="block sensitive">
          <h3>Matched excerpt</h3>
          {!showExcerpt ? (
            <button type="button" className="secondary" onClick={() => void revealExcerpt()}>
              Reveal excerpt (logged)
            </button>
          ) : (
            <pre className="excerpt">{row.excerpt ?? flag?.excerpt ?? "No excerpt stored."}</pre>
          )}
        </section>
      )}

      {flagged && (
        <section className="block sensitive">
          <h3>Exact synthetic text sent</h3>
          {!showSynthetic ? (
            <button type="button" className="secondary" onClick={() => void revealSynthetic()}>
              Reveal synthetic text (logged)
            </button>
          ) : (
            <pre className="excerpt">{row.synthetic_text ?? "No synthetic text stored."}</pre>
          )}
        </section>
      )}
    </aside>
  );
}
