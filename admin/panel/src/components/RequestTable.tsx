/** Live request table with filters and export. */

import { useMemo, useState } from "react";
import type { RequestFilters, RequestRow } from "../types";
import { EMPTY_FILTERS } from "../types";
import { percent, shortHash, toCsv, toJsonl, download, timestampSlug, formatTs, verdictText } from "../lib/format";
import { logAdminAction, verdictClass } from "../lib/api";
import type { AdminSession } from "../types";

interface Props {
  rows: RequestRow[];
  filters: RequestFilters;
  onFilters: (filters: RequestFilters) => void;
  onSelect: (row: RequestRow) => void;
  loading: boolean;
  error: string;
  live: boolean;
  lastEventAt: string | null;
  session: AdminSession;
}

const VERDICTS = ["", "ALLOW", "FLAG", "BLOCK"] as const;

export function RequestTable(props: Props) {
  const { rows, filters, onFilters, onSelect, loading, error, live, lastEventAt, session } = props;
  const [exporting, setExporting] = useState(false);

  const blockingDelta = useMemo(
    () => rows.filter((row) => row.verdict === "BLOCK").length,
    [rows],
  );

  function patch(partial: Partial<RequestFilters>) {
    onFilters({ ...filters, ...partial });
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
            {rows.length} rows · {blockingDelta} blocked ·{" "}
            <span className={live ? "dot live" : "dot stale"} />
            {live ? "realtime" : "polling fallback"}
            {lastEventAt ? ` · last event ${new Date(lastEventAt).toLocaleTimeString()}` : ""}
          </p>
        </div>
        <div className="actions">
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
        <select value={filters.verdict} onChange={(event) => patch({ verdict: event.target.value as RequestFilters["verdict"] })}>
          {VERDICTS.map((verdict) => (
            <option key={verdict || "any"} value={verdict}>
              {verdict || "Any verdict"}
            </option>
          ))}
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
      {loading && rows.length === 0 && <p className="muted">Loading recent requests…</p>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Client</th>
              <th>Host</th>
              <th>Kind</th>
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
            {rows.map((row) => (
              <tr key={row.request_id} className={row.verdict === "BLOCK" ? "row-block" : row.verdict === "FLAG" ? "row-flag" : ""}>
                <td title={row.ts}>{formatTs(row.ts)}</td>
                <td>
                  <div>{row.client_ip}</div>
                  <div className="muted small">{row.user ?? "unmapped"}</div>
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
                </td>
                <td>{row.action}</td>
                <td>{row.latency_ms == null ? "—" : `${Math.round(row.latency_ms)} ms`}</td>
                <td>
                  {row.bad_credit}
                  {row.bad_credit_delta ? <span className="muted small"> (+{row.bad_credit_delta})</span> : null}
                </td>
                <td>
                  <button type="button" className="link" onClick={() => onSelect(row)}>
                    Detail
                  </button>
                </td>
              </tr>
            ))}
            {rows.length === 0 && !loading && (
              <tr>
                <td colSpan={12} className="muted center">
                  No requests match these filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
