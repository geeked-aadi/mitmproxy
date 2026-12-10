/** DPDP Privacy Layer controls, structured request cards/table, filters, export, and detail drawer. */

import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import type { AdminSession, DpdpEventRow, DpdpMaskMode, DpdpOutcome } from "../types";
import {
  fetchDpdpEvents,
  logAdminAction,
  setDpdpEnabled,
  setDpdpMaskMode,
  subscribeDpdpEvents,
  verdictClass,
} from "../lib/api";
import { download, formatTs, relativeTime, timestampSlug } from "../lib/format";

interface Props {
  session: AdminSession;
  dpdpEnabled: boolean;
  dpdpMaskMode: DpdpMaskMode;
  busyToggle: boolean;
  onSettingsChange: (enabled: boolean, maskMode: DpdpMaskMode) => void;
}

const MASK_TOKEN_RE = /(\[MASKED_[A-Z0-9_]+\]|<[A-Z0-9_]+_\d+>)/g;

const OUTCOMES: ReadonlyArray<"" | DpdpOutcome> = [
  "",
  "HELD_PENDING_CONSENT",
  "MASKED_AND_SENT",
  "MASKED_BLOCKED_BY_PI",
  "CANCELLED",
  "SUPERSEDED",
  "CLEAN_ALLOWED",
  "CLEAN_BLOCKED_BY_PI",
  "ERROR",
];

type ViewMode = "cards" | "table";

function renderHighlightedMaskedText(text: string | null | undefined): ReactNode {
  if (!text) return <span className="muted">—</span>;
  const parts = text.split(MASK_TOKEN_RE);
  return parts.map((part, idx) => {
    if (MASK_TOKEN_RE.test(part)) {
      MASK_TOKEN_RE.lastIndex = 0;
      return (
        <span key={idx} className="dpdp-token">
          {part}
        </span>
      );
    }
    MASK_TOKEN_RE.lastIndex = 0;
    return <span key={idx}>{part}</span>;
  });
}

function outcomeBadgeClass(outcome: DpdpOutcome): string {
  switch (outcome) {
    case "MASKED_AND_SENT":
    case "CLEAN_ALLOWED":
      return "v-allow";
    case "HELD_PENDING_CONSENT":
    case "SUPERSEDED":
      return "v-flag";
    case "CANCELLED":
    case "MASKED_BLOCKED_BY_PI":
    case "CLEAN_BLOCKED_BY_PI":
    case "ERROR":
      return "v-block";
    default:
      return "";
  }
}

function cardBorderClass(outcome: DpdpOutcome): string {
  switch (outcome) {
    case "MASKED_AND_SENT":
    case "CLEAN_ALLOWED":
      return "card-allow";
    case "HELD_PENDING_CONSENT":
    case "SUPERSEDED":
      return "card-flag";
    default:
      return "card-block";
  }
}

function dpdpToCsv(rows: DpdpEventRow[]): string {
  const header = [
    "request_id",
    "ts",
    "client_ip",
    "user",
    "host",
    "site",
    "kind",
    "file_name",
    "outcome",
    "mask_mode",
    "stage",
    "entity_counts",
    "reason",
    "parent_request_id",
    "pi_request_id",
    "pi_verdict",
    "latency_ms",
  ].join(",");
  const esc = (v: unknown) => {
    const s = v == null ? "" : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = rows.map((r) =>
    [
      r.request_id,
      r.ts,
      r.client_ip,
      r.user ?? "",
      r.host,
      r.site,
      r.kind,
      r.file_name ?? "",
      r.outcome,
      r.mask_mode,
      r.stage ?? "",
      JSON.stringify(r.entity_counts || {}),
      r.reason ?? "",
      r.parent_request_id ?? "",
      r.pi_request_id ?? "",
      r.pi_verdict ?? "",
      r.latency_ms ?? "",
    ]
      .map(esc)
      .join(","),
  );
  return [header, ...lines].join("\n") + "\n";
}

export function DpdpSettingsPage({
  session,
  dpdpEnabled,
  dpdpMaskMode,
  busyToggle,
  onSettingsChange,
}: Props) {
  const [events, setEvents] = useState<DpdpEventRow[]>([]);
  const [selected, setSelected] = useState<DpdpEventRow | null>(null);
  const [showSynthetic, setShowSynthetic] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [viewMode, setViewMode] = useState<ViewMode>("cards");
  const [outcomeFilter, setOutcomeFilter] = useState<"" | DpdpOutcome>("");
  const [kindFilter, setKindFilter] = useState<"" | "prompt" | "file">("");
  const [ipFilter, setIpFilter] = useState("");
  const [hostFilter, setHostFilter] = useState("");
  const [hideClean, setHideClean] = useState(true);

  const load = useCallback(async () => {
    try {
      setEvents(await fetchDpdpEvents(150));
      setError("");
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const unsub = subscribeDpdpEvents((row) => {
      setEvents((prev) => {
        const idx = prev.findIndex((item) => item.request_id === row.request_id);
        const next = idx === -1 ? [row, ...prev] : prev.map((item, i) => (i === idx ? row : item));
        return next.slice(0, 150);
      });
    });
    const timer = window.setInterval(() => void load(), 15_000);
    return () => {
      unsub();
      window.clearInterval(timer);
    };
  }, [load]);

  const filtered = useMemo(() => {
    const ipNeedle = ipFilter.trim().toLowerCase();
    const hostNeedle = hostFilter.trim().toLowerCase();
    return events.filter((row) => {
      if (hideClean && row.outcome === "CLEAN_ALLOWED" && !outcomeFilter) return false;
      if (outcomeFilter && row.outcome !== outcomeFilter) return false;
      if (kindFilter && row.kind !== kindFilter) return false;
      if (ipNeedle) {
        const u = (row.user || "").toLowerCase();
        if (!row.client_ip.toLowerCase().includes(ipNeedle) && !u.includes(ipNeedle)) return false;
      }
      if (hostNeedle && !row.host.toLowerCase().includes(hostNeedle)) return false;
      return true;
    });
  }, [events, hideClean, outcomeFilter, kindFilter, ipFilter, hostFilter]);

  async function toggleEnabled(next: boolean) {
    setSaving(true);
    setError("");
    try {
      await setDpdpEnabled(next, session);
      onSettingsChange(next, dpdpMaskMode);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setSaving(false);
    }
  }

  async function changeMaskMode(nextMode: DpdpMaskMode) {
    setSaving(true);
    setError("");
    try {
      await setDpdpMaskMode(nextMode, session);
      onSettingsChange(dpdpEnabled, nextMode);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setSaving(false);
    }
  }

  async function exportLogs(fmt: "csv" | "jsonl") {
    const stamp = timestampSlug();
    if (fmt === "csv") {
      download(`dpdp-events-${stamp}.csv`, dpdpToCsv(filtered), "text/csv;charset=utf-8");
    } else {
      const jsonl = filtered.map((r) => JSON.stringify(r)).join("\n") + "\n";
      download(`dpdp-events-${stamp}.jsonl`, jsonl, "application/x-ndjson");
    }
    await logAdminAction(session, "export_requests", {
      note: `DPDP ${fmt} export (${filtered.length} rows)`,
      metadata: { source: "dpdp_events", fmt, count: filtered.length },
    });
  }

  async function revealSynthetic(row: DpdpEventRow) {
    setShowSynthetic(true);
    await logAdminAction(session, "view_synthetic", {
      targetIp: row.client_ip,
      targetUser: row.user,
      requestId: row.request_id,
      note: "DPDP synthetic reply revealed",
    });
  }

  return (
    <section className="panel">
      <header className="panel-head">
        <div>
          <h2>DPDP Privacy Layer</h2>
          <p className="muted">
            Scans prompts &amp; attached files first, asks explicit yes/no consent on PII, masks before Prompt Injection inspection, and logs structured zero-PII records.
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
          <button type="button" className="secondary" onClick={() => void exportLogs("csv")}>
            Export CSV
          </button>
          <button type="button" className="secondary" onClick={() => void exportLogs("jsonl")}>
            Export JSONL
          </button>
          <button type="button" className="secondary" onClick={() => void load()}>
            Refresh
          </button>
        </div>
      </header>

      {error && <p className="error">{error}</p>}

      <div className="dpdp-controls-card">
        <div className="dpdp-control-row">
          <div>
            <strong>Sensitive Data Protection (DPDP Consent &amp; Masking)</strong>
            <p className="muted small">
              When enabled, requests containing PII receive a synthetic consent reply first and are masked only if the user replies <code>yes</code>.
            </p>
          </div>
          <label className="dpdp-switch">
            <input
              type="checkbox"
              checked={dpdpEnabled}
              disabled={saving || busyToggle}
              onChange={(e) => void toggleEnabled(e.target.checked)}
            />
            <span className={`badge ${dpdpEnabled ? "v-allow" : "v-block"}`}>
              {dpdpEnabled ? "ENABLED" : "DISABLED"}
            </span>
          </label>
        </div>

        <div className="dpdp-control-row">
          <div>
            <strong>Masking Token Format</strong>
            <p className="muted small">
              <code>MASK</code> replaces PII with <code>[MASKED_PAN]</code> / <code>[MASKED_PERSON]</code>; <code>TOKENIZE</code> uses numbered placeholders like <code>&lt;PAN_1&gt;</code>.
            </p>
          </div>
          <select
            value={dpdpMaskMode}
            disabled={saving || busyToggle}
            onChange={(e) => void changeMaskMode(e.target.value as DpdpMaskMode)}
          >
            <option value="MASK">MASK ([MASKED_TYPE])</option>
            <option value="TOKENIZE">TOKENIZE (&lt;TYPE_1&gt;)</option>
          </select>
        </div>
      </div>

      <h3 style={{ marginTop: "1rem" }}>Structured DPDP Request Log ({filtered.length})</h3>

      <div className="filters">
        <input
          placeholder="IP or user contains"
          value={ipFilter}
          onChange={(e) => setIpFilter(e.target.value)}
        />
        <input
          placeholder="Host contains"
          value={hostFilter}
          onChange={(e) => setHostFilter(e.target.value)}
        />
        <select
          value={kindFilter}
          onChange={(e) => setKindFilter(e.target.value as "" | "prompt" | "file")}
          aria-label="Kind"
        >
          <option value="">Any type</option>
          <option value="prompt">Prompt</option>
          <option value="file">File</option>
        </select>
        <select
          value={outcomeFilter}
          onChange={(e) => setOutcomeFilter(e.target.value as "" | DpdpOutcome)}
          aria-label="Outcome"
        >
          {OUTCOMES.map((o) => (
            <option key={o || "any"} value={o}>
              {o || "Any outcome"}
            </option>
          ))}
        </select>
        <label className="inline">
          <input
            type="checkbox"
            checked={!hideClean}
            onChange={(e) => setHideClean(!e.target.checked)}
          />
          Show clean pass-throughs
        </label>
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setOutcomeFilter("");
            setKindFilter("");
            setIpFilter("");
            setHostFilter("");
            setHideClean(true);
          }}
        >
          Clear
        </button>
      </div>

      {loading && events.length === 0 && <p className="muted">Loading DPDP events…</p>}

      {viewMode === "cards" ? (
        <div className="card-grid">
          {filtered.map((row) => {
            const entries = Object.entries(row.entity_counts || {});
            const totalEntities = entries.reduce((acc, [, v]) => acc + Number(v || 0), 0);
            const findings = row.findings ?? [];
            return (
              <article key={row.request_id} className={`req-card struct-card ${cardBorderClass(row.outcome)}`}>
                <div className="req-card-head">
                  <div className="pill-row">
                    <span className={`badge ${outcomeBadgeClass(row.outcome)}`}>{row.outcome}</span>
                    <span className="pill kind-pill">{row.kind.toUpperCase()}</span>
                    <span className="pill mode-pill">{row.mask_mode}</span>
                    {row.pi_verdict && (
                      <span className={`badge ${verdictClass(row.pi_verdict as "ALLOW" | "FLAG" | "BLOCK")}`}>
                        PI: {row.pi_verdict}
                      </span>
                    )}
                  </div>
                  <span className="muted small" title={formatTs(row.ts)}>
                    {relativeTime(row.ts)}
                  </span>
                </div>

                <div className="struct-meta-grid">
                  <div className="struct-cell">
                    <span className="struct-label">Client</span>
                    <div className="struct-val">
                      <strong>{row.user ?? "unmapped"}</strong>{" "}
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

                {row.file_name && (
                  <div className="struct-file-box">
                    <div className="struct-file-title">
                      <strong>Attached File: {row.file_name}</strong>
                    </div>
                  </div>
                )}

                <div className="struct-metrics">
                  <div className="struct-metric">
                    <span className="struct-label">PII Entities</span>
                    <div className="struct-val mono">
                      <strong>{totalEntities}</strong>
                    </div>
                  </div>
                  <div className="struct-metric">
                    <span className="struct-label">Stage</span>
                    <div className="struct-val mono">{row.stage ?? "dpdp_scan"}</div>
                  </div>
                  <div className="struct-metric">
                    <span className="struct-label">Latency</span>
                    <div className="struct-val mono">
                      {row.latency_ms == null ? "—" : `${Math.round(row.latency_ms)} ms`}
                    </div>
                  </div>
                  <div className="struct-metric">
                    <span className="struct-label">Correlation</span>
                    <div className="struct-val mono small">
                      {row.pi_request_id
                        ? `PI:${row.pi_request_id.slice(0, 8)}`
                        : row.parent_request_id
                          ? `Hold:${row.parent_request_id.slice(0, 8)}`
                          : `ID:${row.request_id.slice(0, 8)}`}
                    </div>
                  </div>
                </div>

                {entries.length > 0 && (
                  <div className="signal-chips">
                    {entries.map(([etype, cnt]) => (
                      <span key={etype} className="pill pill-flag mono">
                        {etype}: {cnt}
                      </span>
                    ))}
                  </div>
                )}

                <div className="struct-reason">
                  <span className="struct-label">Exact Reason</span>
                  <p>{row.reason || "Processed by DPDP privacy layer."}</p>
                  {row.pi_reason && (
                    <p className="muted small" style={{ marginTop: "0.25rem" }}>
                      <strong>Security Gateway:</strong> {row.pi_reason}
                    </p>
                  )}
                </div>

                {findings.length > 0 && (
                  <div className="struct-excerpt">
                    <span className="struct-label">Structured Findings ({findings.length})</span>
                    <div className="pill-row">
                      {findings.slice(0, 4).map((f, idx) => (
                        <span key={`${f.entity_type}-${idx}`} className="pill mono small">
                          {f.entity_type} · {f.location ?? row.kind}
                          {f.line ? `:${f.line}` : ""} · {f.masked_preview}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {row.masked_text && (
                  <div className="struct-excerpt">
                    <span className="struct-label">Masked Preview</span>
                    <div className="card-excerpt mono">
                      {renderHighlightedMaskedText(
                        row.masked_text.length > 180
                          ? `${row.masked_text.slice(0, 180)}…`
                          : row.masked_text,
                      )}
                    </div>
                  </div>
                )}

                <footer className="req-card-foot">
                  <span className="muted small mono">{formatTs(row.ts)}</span>
                  <div className="actions">
                    <button
                      type="button"
                      className="secondary small-btn"
                      onClick={() => {
                        setSelected(row);
                        setShowSynthetic(false);
                      }}
                    >
                      Detail
                    </button>
                  </div>
                </footer>
              </article>
            );
          })}
          {!loading && filtered.length === 0 && (
            <p className="muted center">No DPDP events match these filters.</p>
          )}
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Client</th>
                <th>Site / Host</th>
                <th>Type</th>
                <th>Detected PII</th>
                <th>Outcome</th>
                <th>Exact Reason</th>
                <th>Masked Preview</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((row) => {
                const entries = Object.entries(row.entity_counts || {});
                return (
                  <tr
                    key={row.request_id}
                    onClick={() => {
                      setSelected(row);
                      setShowSynthetic(false);
                    }}
                    style={{ cursor: "pointer" }}
                  >
                    <td title={formatTs(row.ts)}>{relativeTime(row.ts)}</td>
                    <td>
                      <div className="mono small">{row.client_ip}</div>
                      <div className="muted small">{row.user ?? "unmapped"}</div>
                    </td>
                    <td>
                      <div>{row.site}</div>
                      <div className="muted small">{row.host}</div>
                    </td>
                    <td>
                      <span className="mono small">{row.kind}</span>
                      {row.file_name && <div className="muted small">{row.file_name}</div>}
                    </td>
                    <td>
                      <div className="pill-row">
                        {entries.length === 0 ? (
                          <span className="muted">—</span>
                        ) : (
                          entries.map(([etype, cnt]) => (
                            <span key={etype} className="pill pill-flag mono">
                              {etype}: {cnt}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td>
                      <span className={`badge ${outcomeBadgeClass(row.outcome)}`}>{row.outcome}</span>
                      {row.pi_verdict && (
                        <div className="muted small">PI: {row.pi_verdict}</div>
                      )}
                    </td>
                    <td className="wrap-cell small">{row.reason || "—"}</td>
                    <td className="dpdp-preview-cell mono small">
                      {renderHighlightedMaskedText(
                        row.masked_text && row.masked_text.length > 140
                          ? `${row.masked_text.slice(0, 140)}…`
                          : row.masked_text,
                      )}
                    </td>
                  </tr>
                );
              })}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={8} className="muted center">
                    No DPDP sensitive-data events match these filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {selected && (
        <aside className="detail" style={{ marginTop: "1rem" }}>
          <header className="panel-head">
            <div>
              <h3>DPDP Request {selected.request_id}</h3>
              <p className="muted small">
                {formatTs(selected.ts)} · {selected.client_ip} ({selected.user ?? "unmapped"}) · {selected.host}
              </p>
            </div>
            <button type="button" className="secondary" onClick={() => setSelected(null)}>
              Close
            </button>
          </header>

          <div className="block">
            <h3>Structured Metadata</h3>
            <dl className="kv">
              <dt>Outcome</dt>
              <dd>
                <span className={`badge ${outcomeBadgeClass(selected.outcome)}`}>{selected.outcome}</span>
              </dd>
              <dt>Stage / Mask Mode</dt>
              <dd className="mono">
                {selected.stage ?? "dpdp_scan"} · {selected.mask_mode}
              </dd>
              <dt>Request Type</dt>
              <dd className="mono">{selected.kind}</dd>
              <dt>File</dt>
              <dd className="mono">{selected.file_name ?? "—"}</dd>
              <dt>Parent Hold ID</dt>
              <dd className="mono small">{selected.parent_request_id ?? "—"}</dd>
              <dt>Linked PI Request</dt>
              <dd className="mono small">
                {selected.pi_request_id ? `${selected.pi_request_id} (${selected.pi_verdict ?? "—"})` : "—"}
              </dd>
              <dt>Latency</dt>
              <dd className="mono">{selected.latency_ms == null ? "—" : `${selected.latency_ms.toFixed(1)} ms`}</dd>
              <dt>Detected Entities</dt>
              <dd className="pill-row">
                {Object.entries(selected.entity_counts || {}).length === 0
                  ? "—"
                  : Object.entries(selected.entity_counts || {}).map(([k, v]) => (
                      <span key={k} className="pill pill-flag mono">
                        {k}: {v}
                      </span>
                    ))}
              </dd>
            </dl>
          </div>

          <div className="block">
            <h3>Exact Reason</h3>
            <p>{selected.reason || "—"}</p>
            {selected.pi_reason && (
              <p className="muted small" style={{ marginTop: "0.4rem" }}>
                <strong>Prompt Injection Gateway Reason:</strong> {selected.pi_reason}
              </p>
            )}
          </div>

          {(selected.findings ?? []).length > 0 && (
            <div className="block">
              <h3>Structured Findings ({selected.findings?.length})</h3>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Entity</th>
                      <th>Location</th>
                      <th>Line</th>
                      <th>Redacted Preview</th>
                      <th>Detector</th>
                      <th>Confidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(selected.findings ?? []).map((f, idx) => (
                      <tr key={`${f.entity_type}-${idx}`}>
                        <td className="mono">{f.entity_type}</td>
                        <td className="mono">{f.location ?? selected.kind}</td>
                        <td className="mono">{f.line ?? "—"}</td>
                        <td className="mono">{f.masked_preview}</td>
                        <td className="mono">{f.source ?? "dpdp"}</td>
                        <td className="mono">
                          {typeof f.confidence === "number" ? `${Math.round(f.confidence * 100)}%` : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="block">
            <h3>Masked Content (Zero Raw PII)</h3>
            <pre className="dpdp-masked-box">{renderHighlightedMaskedText(selected.masked_text)}</pre>
          </div>

          {selected.synthetic_text && (
            <div className="block sensitive">
              <h3>Exact Synthetic Reply Sent</h3>
              {!showSynthetic ? (
                <button
                  type="button"
                  className="secondary"
                  onClick={() => void revealSynthetic(selected)}
                >
                  Reveal synthetic reply (logged)
                </button>
              ) : (
                <pre className="excerpt">{selected.synthetic_text}</pre>
              )}
            </div>
          )}
        </aside>
      )}
    </section>
  );
}
