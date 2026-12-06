/** Live structured request feed (complete requests only) with filters, export, and quick user-blocking. */

import { useMemo, useState } from "react";
import type { AdminSession, BlockedRow, RequestFilters, RequestRow } from "../types";
import { EMPTY_FILTERS } from "../types";
import {
  actionLabel,
  download,
  formatBytes,
  formatTs,
  percent,
  shortHash,
  timestampSlug,
  toCsv,
  toJsonl,
  verdictText,
} from "../lib/format";
import { logAdminAction, verdictClass } from "../lib/api";

interface Props {
  rows: RequestRow[];
  filters: RequestFilters;
  onFilters: (filters: RequestFilters) => void;
  onSelect: (row: RequestRow) => void;
  onOpenUser: (ip: string) => void;
  blockedIps: Record<string, BlockedRow>;
  onBlockUser: (ip: string, user: string | null, suggestedReason?: string) => void;
  onUnblockUser: (ip: string, user: string | null) => Promise<void>;
  busyBlockIp: string | null;
  loading: boolean;
  error: string;
  live: boolean;
  lastEventAt: string | null;
  session: AdminSession;
}

const VERDICTS = ["", "ALLOW", "FLAG", "BLOCK"] as const;
const KINDS = ["", "prompt", "file"] as const;

type ViewMode = "cards" | "table";

export function RequestTable(props: Props) {
  const {
    rows,
    filters,
    onFilters,
    onSelect,
    onOpenUser,
    blockedIps,
    onBlockUser,
    onUnblockUser,
    busyBlockIp,
    loading,
    error,
    live,
    lastEventAt,
    session,
  } = props;
  const [exporting, setExporting] = useState(false);
  const [viewMode, setViewMode] = useState<ViewMode>("cards");
  const [revealedExcerpts, setRevealedExcerpts] = useState<Record<string, boolean>>({});

  const blockingDelta = useMemo(
    () => rows.filter((row) => row.verdict === "BLOCK").length,
    [rows],
  );

  function patch(partial: Partial<RequestFilters>) {
    onFilters({ ...filters, ...partial });
  }

  async function revealCardExcerpt(row: RequestRow) {
    setRevealedExcerpts((prev) => ({ ...prev, [row.request_id]: true }));
    await logAdminAction(session, "view_excerpt", {
      targetIp: row.client_ip,
      requestId: row.request_id,
      note: "excerpt revealed from card view",
    });
  }

  async function exportRows(kind: "csv" | "jsonl") {
    setExporting(true);
    try {
      const stamp = timestampSlug();
      if (kind === "csv") {
        download(`requests-${stamp}.csv`, toCsv(rows), "text/csv;charset=utf-8");
      } else {
        download(`requests-${stamp}.jsonl`, toJsonl(rows), "application/x-ndjson");
      }
      await logAdminAction(session, "export_requests", {
        note: `${kind} export of ${rows.length} rows`,
        metadata: { kind, count: rows.length },
      });
    } finally {
      setExporting(false);
    }
  }

  return (
    <section className="panel">
      <header className="panel-head">
        <div>
          <h2>Requests</h2>
          <p className="muted">
            {rows.length} complete {rows.length === 1 ? "request" : "requests"} · {blockingDelta} blocked ·{" "}
            <span className={live ? "dot live" : "dot stale"} />
            {live ? "realtime" : "polling fallback"}
            {lastEventAt ? ` · last event ${new Date(lastEventAt).toLocaleTimeString()}` : ""}
          </p>
        </div>
        <div className="actions">
          <div className="tabs" role="group" aria-label="View mode">
            <button
              type="button"
              className={viewMode === "cards" ? "tab active" : "tab"}
              onClick={() => setViewMode("cards")}
            >
              Structured Cards
            </button>
            <button
              type="button"
              className={viewMode === "table" ? "tab active" : "tab"}
              onClick={() => setViewMode("table")}
            >
              Table
            </button>
          </div>
          <button type="button" className="secondary" onClick={() => void exportRows("csv")} disabled={exporting}>
            Export CSV
          </button>
          <button type="button" className="secondary" onClick={() => void exportRows("jsonl")} disabled={exporting}>
            Export JSONL
          </button>
        </div>
      </header>

      <div className="filters">
        <input
          placeholder="IP contains"
          value={filters.ip}
          onChange={(event) => patch({ ip: event.target.value })}
        />
        <input
          placeholder="User contains"
          value={filters.user}
          onChange={(event) => patch({ user: event.target.value })}
        />
        <input
          placeholder="Host contains"
          value={filters.host}
          onChange={(event) => patch({ host: event.target.value })}
        />
        <select
          value={filters.kind}
          onChange={(event) => patch({ kind: event.target.value as RequestFilters["kind"] })}
          aria-label="Request kind"
        >
          {KINDS.map((kind) => (
            <option key={kind || "any-kind"} value={kind}>
              {kind ? (kind === "prompt" ? "Prompt" : "File") : "Any type"}
            </option>
          ))}
        </select>
        <select
          value={filters.verdict}
          onChange={(event) => patch({ verdict: event.target.value as RequestFilters["verdict"] })}
          aria-label="Verdict"
        >
          {VERDICTS.map((verdict) => (
            <option key={verdict || "any"} value={verdict}>
              {verdict || "Any verdict"}
            </option>
          ))}
        </select>
        <select
          value={filters.classifier}
          onChange={(event) => patch({ classifier: event.target.value as RequestFilters["classifier"] })}
          aria-label="Classifier score filter"
        >
          <option value="hide_zero">Hide clean (tier1 0.00)</option>
          <option value="nonzero">Classifier &gt; 0.00 only</option>
          <option value="all">All classifier scores</option>
        </select>
        <label className="inline">
          From
          <input type="date" value={filters.dateFrom} onChange={(event) => patch({ dateFrom: event.target.value })} />
        </label>
        <label className="inline">
          To
          <input type="date" value={filters.dateTo} onChange={(event) => patch({ dateTo: event.target.value })} />
        </label>
        <input
          placeholder="File SHA-256"
          value={filters.hash}
          onChange={(event) => patch({ hash: event.target.value })}
          className="wide"
        />
        <button type="button" className="secondary" onClick={() => onFilters({ ...EMPTY_FILTERS })}>
          Clear
        </button>
      </div>

      {error && <p className="error">{error}</p>}
      {loading && rows.length === 0 && <p className="muted">Loading complete requests…</p>}

      {viewMode === "cards" ? (
        <div className="card-grid">
          {rows.map((row) => {
            const isIpBlocked = Boolean(blockedIps[row.client_ip]);
            const tier0Text = row.tier0.hit ? `HIT (${row.tier0.rules.join(", ")})` : "Clean";
            const tier1Text = row.tier1 == null ? "—" : row.tier1.toFixed(2);
            const tier2Text = row.tier2 == null ? null : row.tier2.toFixed(2);
            const excerptVisible = Boolean(revealedExcerpts[row.request_id]);
            const riskPct = Math.min(100, Math.max(0, Math.round(row.score * 100)));

            return (
              <article
                key={row.request_id}
                className={`req-card struct-card ${
                  row.verdict === "BLOCK" ? "card-block" : row.verdict === "FLAG" ? "card-flag" : "card-allow"
                }`}
              >
                <div className="req-card-head">
                  <div className="pill-row">
                    <span className={`badge ${verdictClass(row.verdict)}`}>{row.verdict}</span>
                    <span className="pill kind-pill">{row.kind.toUpperCase()}</span>
                    <span className="pill mode-pill">{row.mode}</span>
                    {row.degraded && <span className="pill pill-degraded">DEGRADED</span>}
                    {row.partially_scanned && <span className="pill pill-warn">PARTIAL</span>}
                    {(row.flags ?? []).map((flag) => (
                      <span key={flag} className="pill pill-flag mono">
                        {flag}
                      </span>
                    ))}
                    {isIpBlocked && <span className="badge v-block">USER BLOCKED</span>}
                  </div>
                  <span className="muted small">{formatTs(row.ts)}</span>
                </div>

                <div className="struct-meta-grid">
                  <div className="struct-cell">
                    <span className="struct-label">Client</span>
                    <div className="struct-val">
                      <button type="button" className="link" onClick={() => onOpenUser(row.client_ip)}>
                        {row.user ?? "unmapped"}
                      </button>{" "}
                      <span className="mono muted small">({row.client_ip})</span>
                    </div>
                  </div>
                  <div className="struct-cell">
                    <span className="struct-label">Destination</span>
                    <div className="struct-val mono">
                      {row.host} <span className="pill site-pill">{row.site}</span>
                    </div>
                  </div>
                </div>

                {row.file && (
                  <div className="struct-file-box">
                    <div className="struct-file-title">
                      <strong>{row.file.name}</strong>
                      <span className="muted small">
                        {formatBytes(row.file.size)} · {row.file.mime}
                      </span>
                    </div>
                    <div className="mono small muted" title={row.file.sha256}>
                      sha256: {shortHash(row.file.sha256)}
                    </div>
                  </div>
                )}

                <div className="struct-metrics">
                  <div className="struct-metric">
                    <span className="struct-label">Risk / Trust</span>
                    <div className="struct-val mono">
                      <strong>{row.score.toFixed(2)}</strong> / {row.trust.toFixed(2)}
                    </div>
                    <div className="mini-bar">
                      <div
                        className={verdictClass(row.verdict)}
                        style={{ width: `${riskPct}%` }}
                      />
                    </div>
                  </div>
                  <div className="struct-metric">
                    <span className="struct-label">Tier 0 Rules</span>
                    <div className={`struct-val mono ${row.tier0.hit ? "v-block" : ""}`}>{tier0Text}</div>
                  </div>
                  <div className="struct-metric">
                    <span className="struct-label">Classifiers</span>
                    <div className="struct-val mono">
                      T1 {tier1Text}
                      {tier2Text != null ? ` · T2 ${tier2Text}` : ""}
                    </div>
                  </div>
                  <div className="struct-metric">
                    <span className="struct-label">Action</span>
                    <div className="struct-val">
                      {actionLabel(row.action)}
                      {row.latency_ms != null ? ` · ${Math.round(row.latency_ms)} ms` : ""}
                    </div>
                  </div>
                </div>

                {row.signals.length > 0 && (
                  <div className="signal-chips">
                    {row.signals.map((sig) => (
                      <span key={sig.name} className="pill signal-pill mono">
                        {sig.name} {percent(sig.share)}
                      </span>
                    ))}
                  </div>
                )}

                <div className="struct-reason">
                  <span className="struct-label">Reason</span>
                  <p>{row.reason}</p>
                </div>

                {row.excerpt && (
                  <div className="struct-excerpt">
                    <span className="struct-label">Matched excerpt</span>
                    {excerptVisible ? (
                      <div className="card-excerpt mono">"{row.excerpt}"</div>
                    ) : (
                      <button
                        type="button"
                        className="link small"
                        onClick={() => void revealCardExcerpt(row)}
                      >
                        Reveal excerpt (logged)
                      </button>
                    )}
                  </div>
                )}

                <footer className="req-card-foot">
                  <span className="muted small mono">
                    credit: {row.bad_credit}
                    {row.bad_credit_delta ? ` (+${row.bad_credit_delta})` : ""}
                  </span>
                  <div className="actions">
                    <button type="button" className="secondary small-btn" onClick={() => onSelect(row)}>
                      Detail
                    </button>
                    {isIpBlocked ? (
                      <button
                        type="button"
                        className="secondary small-btn"
                        disabled={busyBlockIp === row.client_ip}
                        onClick={() => void onUnblockUser(row.client_ip, row.user)}
                      >
                        {busyBlockIp === row.client_ip ? "Unblocking…" : "Unblock"}
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="danger small-btn"
                        onClick={() =>
                          onBlockUser(
                            row.client_ip,
                            row.user,
                            row.verdict !== "ALLOW" ? row.reason : undefined,
                          )
                        }
                      >
                        Block User
                      </button>
                    )}
                  </div>
                </footer>
              </article>
            );
          })}
          {rows.length === 0 && !loading && (
            <p className="muted center">No complete requests match these filters.</p>
          )}
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Client</th>
                <th>Host</th>
                <th>Type</th>
                <th>File</th>
                <th>Score</th>
                <th>Signals</th>
                <th>Verdict</th>
                <th>Action</th>
                <th>Latency</th>
                <th>Credit</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const isIpBlocked = Boolean(blockedIps[row.client_ip]);
                return (
                  <tr
                    key={row.request_id}
                    className={row.verdict === "BLOCK" ? "row-block" : row.verdict === "FLAG" ? "row-flag" : ""}
                  >
                    <td title={row.ts}>{formatTs(row.ts)}</td>
                    <td>
                      <div className="mono">{row.client_ip}</div>
                      <div>
                        <button type="button" className="link small" onClick={() => onOpenUser(row.client_ip)}>
                          {row.user ?? "unmapped"}
                        </button>
                        {isIpBlocked && (
                          <>
                            {" "}
                            <span className="badge v-block">BLOCKED</span>
                          </>
                        )}
                      </div>
                    </td>
                    <td>
                      <div>{row.host}</div>
                      <div className="muted small">{row.site}</div>
                    </td>
                    <td>{row.kind}</td>
                    <td>
                      {row.file ? (
                        <>
                          <div>{row.file.name}</div>
                          <div className="muted small mono" title={row.file.sha256}>
                            {shortHash(row.file.sha256)}
                          </div>
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>{row.score.toFixed(2)}</td>
                    <td className="signals">
                      {row.signals.slice(0, 2).map((signal) => (
                        <div key={signal.name}>
                          <span className="muted small">{signal.name}</span> {percent(signal.share)}
                        </div>
                      ))}
                      {row.signals.length > 2 && <div className="muted small">+{row.signals.length - 2} more</div>}
                      {row.signals.length === 0 && "—"}
                    </td>
                    <td>
                      <span className={`badge ${verdictClass(row.verdict)}`}>{verdictText(row.verdict)}</span>
                      <div className="muted small">{row.mode}</div>
                      {(row.degraded || row.partially_scanned || (row.flags && row.flags.length > 0)) && (
                        <div className="pill-row" style={{ marginTop: "0.2rem" }}>
                          {row.degraded && <span className="pill pill-degraded">degraded</span>}
                          {row.partially_scanned && <span className="pill pill-warn">partial</span>}
                          {(row.flags ?? []).map((flag) => (
                            <span key={flag} className="pill pill-flag mono">
                              {flag}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td>{actionLabel(row.action)}</td>
                    <td>{row.latency_ms == null ? "—" : `${Math.round(row.latency_ms)} ms`}</td>
                    <td>
                      {row.bad_credit}
                      {row.bad_credit_delta ? <span className="muted small"> (+{row.bad_credit_delta})</span> : null}
                    </td>
                    <td className="actions-cell">
                      <button type="button" className="link" onClick={() => onSelect(row)}>
                        Detail
                      </button>
                      {isIpBlocked ? (
                        <button
                          type="button"
                          className="secondary small-btn"
                          disabled={busyBlockIp === row.client_ip}
                          onClick={() => void onUnblockUser(row.client_ip, row.user)}
                        >
                          Unblock
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="danger small-btn"
                          onClick={() =>
                            onBlockUser(
                              row.client_ip,
                              row.user,
                              row.verdict !== "ALLOW" ? row.reason : undefined,
                            )
                          }
                        >
                          Block
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
              {rows.length === 0 && !loading && (
                <tr>
                  <td colSpan={12} className="muted center">
                    No complete requests match these filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
