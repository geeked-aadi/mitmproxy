/** Modal dialog to block a user/IP with a reason that appears in synthetic replies. */

import { useState, type FormEvent } from "react";
import type { AdminSession, BlockedRow } from "../types";
import { blockUser } from "../lib/api";

export interface BlockTarget {
  ip: string;
  user: string | null;
  suggestedReason?: string;
  editableIp?: boolean;
}

interface Props {
  target: BlockTarget;
  session: AdminSession;
  onClose: () => void;
  onBlocked: (row: BlockedRow) => void;
}

const REASON_PRESETS = [
  "Repeated prompt injection attempts",
  "Suspicious file upload policy violation",
  "Unauthorized automation / abuse",
  "Blocked by administrator",
];

export function BlockUserModal({ target, session, onClose, onBlocked }: Props) {
  const [ip, setIp] = useState(target.ip);
  const [userName, setUserName] = useState(target.user ?? "");
  const [reason, setReason] = useState(target.suggestedReason?.trim() || "Blocked by administrator");
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const cleanIp = ip.trim();
    const cleanReason = reason.trim() || "Blocked by administrator";
    if (!cleanIp) {
      setError("Client IP is required.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const resolvedUser = userName.trim() || null;
      await blockUser(session, cleanIp, resolvedUser, cleanReason, notes.trim());
      onBlocked({
        ip: cleanIp,
        user: resolvedUser,
        reason: cleanReason,
        active: true,
        blocked_by: session.userId,
        blocked_at: new Date().toISOString(),
        unblocked_by: null,
        unblocked_at: null,
        notes: notes.trim(),
      });
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="block-modal-title">
      <div className="modal-card">
        <header className="panel-head">
          <div>
            <h2 id="block-modal-title">Block User Access</h2>
            <p className="muted small">
              Blocked users receive a structured synthetic block reply instead of forwarding prompts to AI providers.
            </p>
          </div>
          <button type="button" className="secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </header>

        <form onSubmit={(e) => void submit(e)} className="modal-form">
          <div className="modal-grid">
            <label>
              Client IP
              <input
                value={ip}
                onChange={(e) => setIp(e.target.value)}
                readOnly={!target.editableIp}
                placeholder="e.g. 192.168.1.42"
                required
              />
            </label>
            <label>
              User name (optional)
              <input
                value={userName}
                onChange={(e) => setUserName(e.target.value)}
                readOnly={!target.editableIp && Boolean(target.user)}
                placeholder="unmapped"
              />
            </label>
          </div>

          <label>
            Block reason (shown in synthetic reply)
            <input
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Reason for blocking"
              required
            />
          </label>

          <div className="preset-row">
            {REASON_PRESETS.map((preset) => (
              <button
                key={preset}
                type="button"
                className="chip-btn"
                onClick={() => setReason(preset)}
              >
                {preset}
              </button>
            ))}
          </div>

          <label>
            Internal notes (optional)
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Context for other administrators"
            />
          </label>

          {error && <p className="error">{error}</p>}

          <div className="modal-actions">
            <button type="button" className="secondary" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button type="submit" className="danger" disabled={busy}>
              {busy ? "Blocking…" : "Block User"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
