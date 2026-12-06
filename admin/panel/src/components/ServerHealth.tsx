/** Server health view: heartbeat age (online/offline), GPU telemetry + thermal warning, queue & sync lag. */

import { useCallback, useEffect, useMemo, useState } from "react";
import type { GatewayStatusRow } from "../types";
import { fetchGatewayStatus, subscribeGatewayStatus } from "../lib/api";
import { formatBytes, formatTs, relativeTime, shortHash } from "../lib/format";

const STALE_AFTER_S = 90;
const THERMAL_WARN_C = 80;
const THERMAL_THROTTLE_REASONS = new Set([
  "sw_thermal_slowdown",
  "hw_thermal_slowdown",
  "hw_power_brake_slowdown",
  "hw_slowdown",
]);

function numOrDash(value: number | null | undefined, suffix = "", digits = 1): string {
  if (value == null || Number.isNaN(value)) return "—";
  return `${value.toFixed(digits)}${suffix}`;
}

export function ServerHealth() {
  const [rows, setRows] = useState<GatewayStatusRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [nowMs, setNowMs] = useState(() => Date.now());

  const load = useCallback(async () => {
    try {
      const data = await fetchGatewayStatus(20);
      setRows(data);
      setError("");
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const unsub = subscribeGatewayStatus((row) => {
      setRows((prev) => [row, ...prev.filter((item) => item.id !== row.id)].slice(0, 20));
    });
    const pollId = window.setInterval(() => {
      void load();
    }, 15_000);
    const tickId = window.setInterval(() => setNowMs(Date.now()), 5_000);
    return () => {
      unsub();
      window.clearInterval(pollId);
      window.clearInterval(tickId);
    };
  }, [load]);

  const latest = rows[0] ?? null;
  const ageSeconds = useMemo(() => {
    if (!latest) return null;
    const ts = Date.parse(latest.ts);
    if (Number.isNaN(ts)) return null;
    return Math.max(0, Math.round((nowMs - ts) / 1000));
  }, [latest, nowMs]);

  const online = latest !== null && ageSeconds !== null && ageSeconds <= STALE_AFTER_S;
  const throttleReasons = latest?.gpu_throttle_reasons ?? [];
  const activeThrottle = throttleReasons.filter((r) => r !== "gpu_idle");
  const thermalWarning =
    latest !== null &&
    ((latest.gpu_temp_c != null && latest.gpu_temp_c >= THERMAL_WARN_C) ||
      activeThrottle.some((r) => THERMAL_THROTTLE_REASONS.has(r)));

  const proxyUp = latest?.proxy_up ?? (latest?.details?.proxy_healthy as boolean | undefined) ?? true;
  const gatewayUp = latest?.gateway_up ?? online;

  return (
    <section className="panel">
      <header className="panel-head">
        <div>
          <h2>Server Health</h2>
          <p className="muted">
            {latest
              ? `Host ${latest.host || "gateway"} · last heartbeat ${relativeTime(latest.ts)} (${formatTs(latest.ts)})`
              : "No heartbeat snapshots received yet."}
          </p>
        </div>
        <div className="actions">
          <span className={`badge ${online ? "v-allow" : "v-block"}`}>
            {online ? "ONLINE" : "OFFLINE"}
          </span>
          {latest?.degraded && <span className="badge v-flag">DEGRADED</span>}
          <button type="button" className="secondary" onClick={() => void load()}>
            Refresh
          </button>
        </div>
      </header>

      {error && <p className="error">{error}</p>}
      {loading && rows.length === 0 && <p className="muted">Loading heartbeat telemetry…</p>}

      {latest && thermalWarning && (
        <div className="warn-banner" role="alert">
          <strong>Thermal / Power Throttle Warning:</strong>{" "}
          {latest.gpu_temp_c != null ? `GPU temp ${latest.gpu_temp_c.toFixed(0)} °C` : "GPU thermal event"}
          {activeThrottle.length > 0 ? ` · reasons: ${activeThrottle.join(", ")}` : ""}
        </div>
      )}

      {latest && latest.degraded && (
        <div className="warn-banner" role="status">
          <strong>Degraded Mode:</strong>{" "}
          {latest.fallback_reason || `Inference running on ${latest.inference_provider}`}
        </div>
      )}

      {latest && (
        <div className="health-grid">
          <article className="health-card">
            <h3>Gateway &amp; Inference</h3>
            <dl className="kv">
              <dt>Heartbeat age</dt>
              <dd className="mono">{ageSeconds != null ? `${ageSeconds}s` : "—"}</dd>
              <dt>Status</dt>
              <dd>
                <span className={`badge ${latest.status === "ok" ? "v-allow" : latest.status === "degraded" ? "v-flag" : "v-block"}`}>
                  {latest.status.toUpperCase()}
                </span>
              </dd>
              <dt>Gateway / Proxy</dt>
              <dd className="mono">
                gateway {gatewayUp ? "UP" : "DOWN"} · proxy {proxyUp ? "UP" : "DOWN"}
              </dd>
              <dt>Provider</dt>
              <dd className="mono">
                {latest.inference_provider.toUpperCase()} {latest.inference_fp16 ? "(fp16)" : "(fp32)"} ·{" "}
                {latest.inference_ready ? "ready" : "not ready"}
              </dd>
              <dt>Model</dt>
              <dd className="mono small">{latest.model_version || "—"}</dd>
              <dt>Latency (ms)</dt>
              <dd className="mono">
                p50 {numOrDash(latest.p50_ms)} · p95 {numOrDash(latest.p95_ms)} · p99 {numOrDash(latest.p99_ms)}
              </dd>
            </dl>
          </article>

          <article className="health-card">
            <h3>NVIDIA GPU Telemetry</h3>
            <dl className="kv">
              <dt>Device</dt>
              <dd>{latest.gpu_name || "No GPU / CPU-only"}</dd>
              <dt>Utilization</dt>
              <dd className="mono">{numOrDash(latest.gpu_util_pct, "%", 0)}</dd>
              <dt>VRAM used</dt>
              <dd className="mono">
                {latest.gpu_mem_used_mb != null
                  ? `${latest.gpu_mem_used_mb.toFixed(0)} / ${numOrDash(latest.gpu_mem_total_mb, " MB", 0)}`
                  : "—"}
              </dd>
              <dt>Temperature</dt>
              <dd className={`mono ${latest.gpu_temp_c != null && latest.gpu_temp_c >= THERMAL_WARN_C ? "error" : ""}`}>
                {numOrDash(latest.gpu_temp_c, " °C", 0)}
              </dd>
              <dt>Power draw</dt>
              <dd className="mono">
                {latest.gpu_power_w != null
                  ? `${latest.gpu_power_w.toFixed(1)} W${latest.gpu_power_limit_w != null ? ` / ${latest.gpu_power_limit_w.toFixed(0)} W` : ""}`
                  : "—"}
              </dd>
              <dt>Clocks (SM / Mem)</dt>
              <dd className="mono">
                {numOrDash(latest.gpu_clock_sm_mhz, " MHz", 0)} / {numOrDash(latest.gpu_clock_mem_mhz, " MHz", 0)}
              </dd>
              <dt>Throttle</dt>
              <dd className="mono small">
                {activeThrottle.length > 0 ? activeThrottle.join(", ") : throttleReasons.length > 0 ? throttleReasons.join(", ") : "none"}
              </dd>
            </dl>
          </article>

          <article className="health-card">
            <h3>Queue, Audit &amp; Sync</h3>
            <dl className="kv">
              <dt>Inference queue</dt>
              <dd className="mono">{latest.queue_depth}</dd>
              <dt>Audit queue</dt>
              <dd className="mono">{latest.audit_queue_depth}</dd>
              <dt>Sync pending</dt>
              <dd className="mono">{latest.sync_pending}</dd>
              <dt>Spool size</dt>
              <dd className="mono">{latest.spool_size != null ? formatBytes(latest.spool_size) : "0 B"}</dd>
              <dt>Sync lag</dt>
              <dd className="mono">{latest.sync_lag_ms != null ? `${latest.sync_lag_ms.toFixed(0)} ms` : "—"}</dd>
              <dt>Totals</dt>
              <dd className="mono">
                scans {latest.scans_total} · blocks {latest.blocks_total} · flags {latest.flags_total}
              </dd>
              <dt>Partial / Failed</dt>
              <dd className="mono">
                {latest.partial_scan_count ?? 0} / {latest.failed_count ?? 0}
              </dd>
              <dt>Audit head</dt>
              <dd className="mono small">{shortHash(latest.audit_last_hash)}</dd>
            </dl>
          </article>
        </div>
      )}

      {rows.length > 0 && (
        <div className="table-wrap" style={{ marginTop: "1rem" }}>
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Status</th>
                <th>Provider</th>
                <th>Queue</th>
                <th>p95</th>
                <th>GPU Temp</th>
                <th>GPU Util</th>
                <th>Sync Pending</th>
                <th>Spool</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>{formatTs(r.ts)}</td>
                  <td>
                    <span className={`badge ${r.status === "ok" ? "v-allow" : r.status === "degraded" ? "v-flag" : "v-block"}`}>
                      {r.status}
                    </span>
                  </td>
                  <td className="mono">
                    {r.inference_provider}
                    {r.degraded ? " (degraded)" : ""}
                  </td>
                  <td className="mono">{r.queue_depth}</td>
                  <td className="mono">{numOrDash(r.p95_ms, " ms")}</td>
                  <td className="mono">{numOrDash(r.gpu_temp_c, " °C", 0)}</td>
                  <td className="mono">{numOrDash(r.gpu_util_pct, "%", 0)}</td>
                  <td className="mono">{r.sync_pending}</td>
                  <td className="mono">{r.spool_size != null ? formatBytes(r.spool_size) : "0 B"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
