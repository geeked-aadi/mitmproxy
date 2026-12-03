/** Admin action log: who viewed or changed what. */

import { useEffect, useState } from "react";
import type { AdminAction } from "../types";
import { fetchAdminActions } from "../lib/api";
import { formatTs } from "../lib/format";

export function AuditLog() {
  const [rows, setRows] = useState<AdminAction[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    fetchAdminActions(200)
      .then(setRows)
      .catch((exc: unknown) => setError(exc instanceof Error ? exc.message : String(exc)));
  }, []);

  return (
    <section className="panel">
      <header className="panel-head">
        <div>
          <h2>Admin audit</h2>
          <p className="muted">Every block, export and view of flagged content is recorded here.</p>
        </div>
      </header>
      {error && <p className="error">{error}</p>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target</th>
              <th>Request</th>
              <th>Note</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                <td>{formatTs(row.ts)}</td>
                <td>{row.actor_email ?? row.actor_id ?? "—"}</td>
                <td>{row.action}</td>
                <td>
                  {row.target_ip ?? "—"}
                  {row.target_user ? ` (${row.target_user})` : ""}
                </td>
                <td className="mono small">{row.request_id ?? "—"}</td>
                <td className="muted">{row.note ?? ""}</td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={6} className="muted center">
                  No admin actions yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
