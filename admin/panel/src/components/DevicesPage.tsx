import { useState } from "react";
import type { DeviceKind, DeviceRow } from "../types";

interface DevicesPageProps {
  devices: DeviceRow[];
  onboardingBaseUrl: string;
  onAddDevice: (input: { user_name: string; label: string; kind: DeviceKind; ip?: string }) => Promise<void>;
  onToggleStatus: (device: DeviceRow) => Promise<void>;
}

export function DevicesPage({ devices, onboardingBaseUrl, onAddDevice, onToggleStatus }: DevicesPageProps) {
  const [userName, setUserName] = useState("");
  const [label, setLabel] = useState("");
  const [kind, setKind] = useState<DeviceKind>("lan_ip");
  const [ip, setIp] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    if (!userName.trim() || !label.trim()) return;
    setBusy(true);
    try {
      await onAddDevice({
        user_name: userName.trim(),
        label: label.trim(),
        kind,
        ip: kind === "lan_ip" || kind === "proxy_ip" ? ip.trim() || undefined : undefined,
      });
      setUserName("");
      setLabel("");
      setIp("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel-card">
      <h2>Devices</h2>
      <p className="reminder-banner">
        <strong>LAN Reminder:</strong> Reserve DHCP addresses on your router and turn off
        private/randomized MAC addresses on managed Wi-Fi devices so IP-to-user identity stays stable.
      </p>
      <form onSubmit={(e) => void handleAdd(e)} className="device-form">
        <input
          placeholder="User name"
          value={userName}
          onChange={(e) => setUserName(e.target.value)}
          required
        />
        <input
          placeholder="Device label (e.g. Alice iPhone)"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          required
        />
        <select value={kind} onChange={(e) => setKind(e.target.value as DeviceKind)}>
          <option value="lan_ip">lan_ip (LAN IP)</option>
          <option value="tailscale" disabled>tailscale (not available yet)</option>
          <option value="wireguard" disabled>wireguard (not available yet)</option>
        </select>
        {(kind === "lan_ip" || kind === "proxy_ip") && (
          <input placeholder="LAN IP address" value={ip} onChange={(e) => setIp(e.target.value)} required />
        )}
        <button type="submit" disabled={busy}>
          Add Device
        </button>
      </form>

      <table>
        <thead>
          <tr>
            <th>User</th>
            <th>Label</th>
            <th>Kind</th>
            <th>Status</th>
            <th>Last Seen</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => (
            <tr key={d.id}>
              <td>{d.user_name}</td>
              <td>{d.label}</td>
              <td>{d.kind}</td>
              <td>{d.status}</td>
              <td>{d.last_seen ?? "Never"}</td>
              <td>
                <button type="button" onClick={() => void onToggleStatus(d)}>
                  {d.status === "revoked" ? "Reactivate" : "Revoke"}
                </button>
                <a
                  href={`${onboardingBaseUrl.replace(/\/$/, "")}/setup?device=${encodeURIComponent(d.id)}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  Get setup
                </a>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
