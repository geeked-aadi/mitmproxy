import { useState } from "react";
import type { ConnectionMode, ServerSettingsRow } from "../types";

interface ConnectionPageProps {
  settings: ServerSettingsRow | null;
  onSelectMode: (mode: ConnectionMode) => Promise<void>;
  loading?: boolean;
}

const MODE_LABELS: Record<ConnectionMode, string> = {
  proxy: "Proxy (LAN / Tailnet)",
  wireguard: "WireGuard (Full Tunnel / Mobile)",
  both: "Both (Proxy + WireGuard)",
};

export function ConnectionPage({ settings, onSelectMode, loading = false }: ConnectionPageProps) {
  const [pendingConfirm, setPendingConfirm] = useState<ConnectionMode | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const isPending = loading || submitting || settings?.apply_status === "pending";
  const appliedMode = settings?.applied_mode ?? null;

  async function confirmSwitch() {
    if (!pendingConfirm) return;
    setSubmitting(true);
    try {
      await onSelectMode(pendingConfirm);
    } finally {
      setSubmitting(false);
      setPendingConfirm(null);
    }
  }

  return (
    <section className="panel-card">
      <h2>Connection Mode</h2>
      <div className="status-grid">
        <div>
          <strong>Active (applied) mode:</strong>{" "}
          <span>{appliedMode ? MODE_LABELS[appliedMode] : "Unknown"}</span>
        </div>
        <div>
          <strong>Status:</strong> <span>{settings?.apply_status ?? "unknown"}</span>
          {isPending && <span className="spinner" aria-label="Applying mode"> ⏳ Applying...</span>}
        </div>
        <div>
          <strong>Desired at:</strong> <span>{settings?.desired_at ?? "—"}</span>
        </div>
        <div>
          <strong>Applied at:</strong> <span>{settings?.applied_at ?? "—"}</span>
        </div>
      </div>

      {(settings?.apply_status === "failed" || settings?.apply_status === "rolled_back") && (
        <div role="alert" className="alert-error">
          <strong>
            {settings.apply_status === "rolled_back" ? "Rolled back to previous mode" : "Apply failed"}:
          </strong>{" "}
          {settings.last_error || "Unknown error"}
        </div>
      )}

      <div className="mode-selector">
        <label className="path-toggle">
          <input
            type="checkbox"
            checked={appliedMode === "proxy" || appliedMode === "both"}
            disabled={isPending}
            onChange={() => setPendingConfirm("proxy")}
          />
          <span>lan_proxy — {MODE_LABELS.proxy}</span>
        </label>
        <label className="path-toggle disabled">
          <input type="checkbox" checked={false} disabled />
          <span>tailscale_proxy — not available yet</span>
        </label>
        <label className="path-toggle disabled">
          <input type="checkbox" checked={false} disabled />
          <span>wireguard — not available yet</span>
        </label>
      </div>

      {pendingConfirm && (
        <div role="dialog" aria-modal="true" className="confirm-dialog">
          <h3>Switch to {MODE_LABELS[pendingConfirm]}?</h3>
          <ul>
            <li>Existing client connections will drop briefly during the proxy restart.</li>
            <li>iPhone off Wi-Fi (cellular/mobile data) requires WireGuard mode.</li>
            <li>WireGuard mode routes all of the device&apos;s traffic through the server.</li>
          </ul>
          <div className="dialog-actions">
            <button type="button" onClick={() => void confirmSwitch()} disabled={submitting}>
              Confirm Switch
            </button>
            <button type="button" onClick={() => setPendingConfirm(null)} disabled={submitting}>
              Cancel
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
