/** Blocked users management tab: view active blocks, block new IPs, or unblock existing ones. */

import type { BlockedRow } from "../types";
import { formatTs } from "../lib/format";

interface Props {
  blockedRows: BlockedRow[];
  onOpenUser: (ip: string) => void;
  onBlockNew: () => void;
  onUnblock: (ip: string, user: string | null) => Promise<void>;
  busyIp: string | null;
  error: string;
}

export function BlockedUsers({
  blockedRows,
  onOpenUser,
  onBlockNew,
  onUnblock,
  busyIp,
  error,
}: Props) {
  return (
    <section className="panel">
      <header className="panel-head">
        <div>
          <h2>Blocked users</h2>
          <p className="muted">
            {blockedRows.length} active {blockedRows.length === 1 ? "block" : "blocks"} · blocked users receive a
            structured synthetic reply on prompt sends and cannot reach upstream AI providers.
          </p>
        </div>
        <div className="actions">
          <button type="button" className="danger" onClick={onBlockNew}>
            + Block IP / User
          </button>
        </div>
      </header>

      {error && <p className="error">{error}</p>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Client IP</th>
              <th>User</th>
              <th>Reason (in synthetic reply)</th>
              <th>Blocked at</th>
              <th>Notes</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {blockedRows.map((row) => (
              <tr key={row.ip} className="row-block">
                <td className="mono">{row.ip}</td>
                <td>
                  <button type="button" className="link" onClick={() => onOpenUser(row.ip)}>
                    {row.user ?? "unmapped"}
                  </button>
                </td>
                <td className="wrap-cell">{row.reason}</td>
                <td>{formatTs(row.blocked_at)}</td>
                <td className="muted wrap-cell">{row.notes || "—"}</td>
                <td className="actions-cell">
                  <button type="button" className="link" onClick={() => onOpenUser(row.ip)}>
                    History
                  </button>
                  <button
                    type="button"
                    className="secondary small-btn"
                    disabled={busyIp === row.ip}
                    onClick={() => void onUnblock(row.ip, row.user)}
                  >
                    {busyIp === row.ip ? "Unblocking…" : "Unblock"}
                  </button>
                </td>
              </tr>
            ))}
            {blockedRows.length === 0 && (
              <tr>
                <td colSpan={6} className="muted center">
                  No users are currently blocked.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
