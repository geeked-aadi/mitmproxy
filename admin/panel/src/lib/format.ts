/** Formatting and export helpers shared by the panel views. */

import type { Action, RequestRow, Signal, Verdict } from "../types";

export function formatTs(ts: string): string {
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function relativeTime(ts: string): string {
  const then = new Date(ts).getTime();
  if (Number.isNaN(then)) return ts;
  const seconds = Math.round((Date.now() - then) / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function shortHash(hash: string | null | undefined): string {
  if (!hash) return "—";
  return `${hash.slice(0, 8)}…${hash.slice(-4)}`;
}

export function percent(share: number): string {
  return `${Math.round(share * 100)}%`;
}

export function signalSummary(signals: Signal[]): string {
  if (!signals.length) return "—";
  return signals.map((s) => `${s.name} ${percent(s.share)}`).join(" | ");
}

export function verdictText(verdict: Verdict): string {
  return verdict === "BLOCK" ? "Blocked" : verdict === "FLAG" ? "Flagged" : "Allowed";
}

export function actionLabel(action: Action): string {
  switch (action) {
    case "forward":
      return "Forwarded";
    case "warn_forward":
      return "Warn & Forward";
    case "synthetic_reply":
      return "Synthetic Reply";
    case "403":
      return "403 Blocked";
  }
}

/**
 * Filter out incomplete, chunked, or unscanned telemetry/parse-error rows so
 * the admin panel displays only complete, meaningful requests.
 */
export function isCompleteRequest(row: RequestRow): boolean {
  const reasonLower = (row.reason || "").trim().toLowerCase();
  if (row.verdict === "ALLOW" && reasonLower.startsWith("unscanned:")) {
    return false;
  }
  if (reasonLower.includes("upload_reservations") || reasonLower.includes("comp=block")) {
    return false;
  }
  if (reasonLower.startsWith("unscanned: adapter returned no scannable items")) {
    return false;
  }
  if (
    row.verdict === "ALLOW" &&
    row.kind === "prompt" &&
    !row.tier0?.hit &&
    row.tier1 == null &&
    row.tier2 == null &&
    !reasonLower.startsWith("user_blocked")
  ) {
    return false;
  }
  if (row.verdict === "ALLOW" && row.kind === "file" && !row.file) {
    return false;
  }
  return true;
}

export function matchesClassifierFilter(
  row: RequestRow,
  mode: "hide_zero" | "nonzero" | "all",
): boolean {
  if (mode === "all") return true;
  const t1 = row.tier1 ?? 0;
  const t2 = row.tier2 ?? 0;
  const hasClassifierScore = t1 > 0 || t2 > 0;
  if (mode === "nonzero") return hasClassifierScore;
  // "hide_zero": filter out clean ALLOW requests whose classifier score is 0.00
  if (row.verdict === "ALLOW" && !row.tier0?.hit && !hasClassifierScore) {
    return false;
  }
  return true;
}

/** Columns exported to CSV/JSONL. Content fields are included only for flagged rows. */
export const EXPORT_COLUMNS = [
  "request_id",
  "ts",
  "client_ip",
  "user",
  "host",
  "site",
  "kind",
  "mode",
  "score",
  "trust",
  "verdict",
  "action",
  "latency_ms",
  "reason",
  "bad_credit",
  "bad_credit_delta",
  "flags",
  "degraded",
  "partially_scanned",
  "audit_hash",
  "file_name",
  "file_sha256",
  "has_excerpt",
] as const;

function csvCell(value: unknown): string {
  const text = value == null ? "" : String(value);
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function toCsv(rows: RequestRow[]): string {
  const header = EXPORT_COLUMNS.join(",");
  const lines = rows.map((row) =>
    [
      row.request_id,
      row.ts,
      row.client_ip,
      row.user ?? "",
      row.host,
      row.site,
      row.kind,
      row.mode,
      row.score,
      row.trust,
      row.verdict,
      row.action,
      row.latency_ms ?? "",
      row.reason,
      row.bad_credit,
      row.bad_credit_delta,
      (row.flags ?? []).join("|"),
      row.degraded ? "yes" : "no",
      row.partially_scanned ? "yes" : "no",
      row.audit_hash,
      row.file?.name ?? "",
      row.file?.sha256 ?? "",
      row.excerpt ? "yes" : "no",
    ]
      .map(csvCell)
      .join(","),
  );
  return [header, ...lines].join("\n") + "\n";
}

/** JSONL export never includes excerpt or synthetic text; those are view-logged. */
export function toJsonl(rows: RequestRow[]): string {
  return (
    rows
      .map((row) => {
        const projected: Record<string, unknown> = {};
        for (const column of EXPORT_COLUMNS) {
          if (column === "file_name") projected.file_name = row.file?.name ?? null;
          else if (column === "file_sha256") projected.file_sha256 = row.file?.sha256 ?? null;
          else if (column === "has_excerpt") projected.has_excerpt = Boolean(row.excerpt);
          else projected[column] = (row as unknown as Record<string, unknown>)[column] ?? null;
        }
        return JSON.stringify(projected);
      })
      .join("\n") + "\n"
  );
}

export function download(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function timestampSlug(): string {
  return new Date().toISOString().replace(/[:.]/g, "-").replace("Z", "");
}
