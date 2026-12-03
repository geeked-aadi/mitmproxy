/** Request detail: reason, signal shares, excerpt, synthetic text. */

import { useEffect, useState } from "react";
import type { AdminSession, FlagRow, RequestRow } from "../types";
import { formatBytes, formatTs, percent, shortHash } from "../lib/format";
import { fetchFlagsForIp, logAdminAction, verdictClass } from "../lib/api";

interface Props {
  row: RequestRow;
  session: AdminSession;
  onClose: () => void;
  onOpenUser: (ip: string) => void;
}

/**
 * Flagged content is sensitive: opening a FLAG/BLOCK detail writes a
 * `view_flag` row, and revealing the excerpt or synthetic text writes
 * `view_excerpt` / `view_synthetic` before the text is shown.
 */
export function RequestDetail({ row, session, onClose, onOpenUser }: Props) {
  const [flag, setFlag] = useState<FlagRow | null>(null);
  const [showExcerpt, setShowExcerpt] = useState(false);
  const [showSynthetic, setShowSynthetic] = useState(false);

  const flagged = row.verdict !== "ALLOW";

  useEffect(() => {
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
          <h2>Request {row.request_id}</h2>
          <p className="muted">
            {formatTs(row.ts)} · {row.host} · {row.mode}
          </p>
        </div>
        <button type="button" className="secondary" onClick={onClose}>
          Close
        </button>
      </header>

      <dl className="kv">
        <dt>Verdict</dt>
        <dd>
          <span className={`badge ${verdictClass(row.verdict)}`}>{row.verdict}</span> · action {row.action}
        </dd>
        <dt>Client</dt>
        <dd>
          {row.client_ip} ·{" "}
          <button type="button" className="link" onClick={() => onOpenUser(row.client_ip)}>
            {row.user ?? "unmapped"}
          </button>
        </dd>
        <dt>Score / trust</dt>
        <dd>
          {row.score.toFixed(3)} / {row.trust.toFixed(2)}
        </dd>
        <dt>Tiers</dt>
        <dd>
          tier0 {row.tier0.hit ? `HIT (${row.tier0.rules.join(", ")})` : "clean"} · tier1{" "}
          {row.tier1 == null ? "—" : row.tier1.toFixed(3)} · tier2{" "}
          {row.tier2 == null ? "—" : row.tier2.toFixed(3)}
        </dd>
        <dt>Latency</dt>
        <dd>{row.latency_ms == null ? "—" : `${row.latency_ms.toFixed(1)} ms`}</dd>
        <dt>Bad credit</dt>
        <dd>
          {row.bad_credit}
          {row.bad_credit_delta ? ` (+${row.bad_credit_delta})` : ""}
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
