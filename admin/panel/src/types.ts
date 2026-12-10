/** Shared types mirroring the frozen contracts in the project abstract. */

export type Site = "chatgpt" | "claude" | "gemini" | "api";
export type Kind = "prompt" | "file";
export type Verdict = "ALLOW" | "FLAG" | "BLOCK";
export type Action = "forward" | "warn_forward" | "synthetic_reply" | "403";
export type Mode = "MONITOR" | "ENFORCE";
export type ConnectionMode = "proxy" | "wireguard" | "both";
export type ApplyStatus = "applied" | "pending" | "failed" | "rolled_back";
export type DeviceKind = "lan_ip" | "tailscale" | "wireguard" | "proxy_ip";
export type DeviceStatus = "active" | "pending" | "revoked";

export interface ConnectionPaths {
  lan_proxy: boolean;
  tailscale_proxy: boolean;
  wireguard: boolean;
}

export interface ServerSettingsRow {
  id: number;
  desired_mode: ConnectionMode;
  applied_mode: ConnectionMode | null;
  desired_paths?: ConnectionPaths;
  applied_paths?: ConnectionPaths;
  apply_status: ApplyStatus;
  last_error: string | null;
  desired_by: string | null;
  desired_at: string;
  applied_at: string | null;
  bind_addresses: string[];
  pac_url: string | null;
}

export interface DeviceRow {
  id: string;
  user_name: string;
  label: string;
  kind: DeviceKind;
  ip: string | null;
  wg_public_key: string | null;
  wg_port: number | null;
  status: DeviceStatus;
  created_by: string | null;
  created_at: string;
  revoked_at: string | null;
  last_seen: string | null;
}

export interface FileMeta {
  name: string;
  mime: string;
  size: number;
  sha256: string;
}

export interface Signal {
  name: string;
  share: number;
}

export interface Tier0 {
  hit: boolean;
  rules: string[];
}

export interface Tier1DetailSegment {
  segment?: string;
  aggregated_score?: number;
  max_score?: number;
  top_k_mean?: number;
  count_above_05?: number;
  count_above_09?: number;
  scale_agreement?: number | null;
  token_count?: number;
  language?: string;
  [key: string]: unknown;
}

export interface Tier1Detail {
  segments?: Tier1DetailSegment[];
  stable?: boolean;
  variants?: Array<Record<string, unknown>>;
}

/** One rows of public.requests (identical to the local request record). */
export interface RequestRow {
  request_id: string;
  ts: string;
  client_ip: string;
  user: string | null;
  host: string;
  site: Site;
  kind: Kind;
  file: FileMeta | null;
  mode: Mode;
  score: number;
  trust: number;
  tier0: Tier0;
  tier1: number | null;
  tier2: number | null;
  client_kind?: DeviceKind | null;
  device_id?: string | null;
  device_label?: string | null;
  signals: Signal[];
  verdict: Verdict;
  action: Action;
  latency_ms: number | null;
  reason: string;
  bad_credit: number;
  bad_credit_delta: number;
  excerpt: string | null;
  synthetic_text: string | null;
  flags?: string[];
  degraded?: boolean;
  partially_scanned?: boolean;
  tier1_detail?: Tier1Detail | null;
  prev_hash: string;
  audit_hash: string;
}

export interface GatewayStatusRow {
  id: number;
  ts: string;
  host: string;
  gateway_version: string;
  status: "ok" | "degraded" | "error";
  proxy_up?: boolean;
  gateway_up?: boolean;
  inference_provider: string;
  inference_fp16: boolean;
  inference_ready: boolean;
  degraded: boolean;
  fallback_reason: string;
  model_version: string;
  queue_depth: number;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
  scans_total: number;
  blocks_total: number;
  flags_total: number;
  partial_scan_count?: number;
  failed_count?: number;
  gpu_name: string;
  gpu_index: number | null;
  gpu_util_pct: number | null;
  gpu_mem_used_mb: number | null;
  gpu_mem_total_mb: number | null;
  gpu_temp_c: number | null;
  gpu_power_w: number | null;
  gpu_power_limit_w: number | null;
  gpu_clock_sm_mhz: number | null;
  gpu_clock_mem_mhz: number | null;
  gpu_throttle_reasons: string[];
  audit_queue_depth: number;
  audit_last_hash: string | null;
  sync_pending: number;
  spool_size?: number;
  sync_lag_ms?: number | null;
  details?: Record<string, unknown>;
}

export interface FlagRow {
  id: number;
  request_id: string;
  ts: string;
  client_ip: string;
  user: string | null;
  host: string;
  category: string;
  reason: string;
  excerpt: string | null;
  score: number;
  verdict: Verdict;
  reviewed: boolean;
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_at: string;
}

export interface CreditEvent {
  id: number;
  request_id: string;
  ts: string;
  client_ip: string;
  user: string | null;
  delta: number;
  total_after: number;
  severity: "flag" | "block" | "reversal";
  reason: string;
  reversed_request_id?: string | null;
}

export interface UserRow {
  ip: string;
  user_name: string;
  notes: string;
  source: string;
  created_at: string;
  updated_at: string;
}

export interface ActivityRow {
  ip: string;
  user: string | null;
  last_seen: string;
  last_host: string | null;
  last_site: Site | null;
  last_verdict: Verdict | null;
  request_count: number;
  updated_at: string;
}

export interface BlockedRow {
  ip: string;
  user: string | null;
  reason: string;
  active: boolean;
  blocked_by: string | null;
  blocked_at: string;
  unblocked_by: string | null;
  unblocked_at: string | null;
  notes: string;
}

export interface AdminAction {
  id: number;
  ts: string;
  actor_id: string | null;
  actor_email: string | null;
  action: string;
  target_ip: string | null;
  target_user: string | null;
  request_id: string | null;
  note: string | null;
  metadata: Record<string, unknown>;
}

export type ClassifierFilter = "hide_zero" | "nonzero" | "all";

export interface RequestFilters {
  ip: string;
  user: string;
  host: string;
  kind: "" | Kind;
  verdict: "" | Verdict;
  classifier: ClassifierFilter;
  dateFrom: string;
  dateTo: string;
  hash: string;
}

export const EMPTY_FILTERS: RequestFilters = {
  ip: "",
  user: "",
  host: "",
  kind: "",
  verdict: "",
  classifier: "hide_zero",
  dateFrom: "",
  dateTo: "",
  hash: "",
};

export interface AdminSession {
  userId: string;
  email: string;
  role: string;
}

export type DpdpMaskMode = "MASK" | "TOKENIZE";

export type DpdpOutcome =
  | "HELD_PENDING_CONSENT"
  | "MASKED_AND_SENT"
  | "MASKED_BLOCKED_BY_PI"
  | "CANCELLED"
  | "SUPERSEDED"
  | "CLEAN_ALLOWED"
  | "CLEAN_BLOCKED_BY_PI"
  | "PASSTHROUGH_DISABLED"
  | "ERROR";

export interface DpdpFinding {
  entity_type: string;
  masked_preview: string;
  start?: number;
  end?: number;
  confidence?: number;
  source?: string;
  line?: number | null;
  location?: string | null;
}

export interface DpdpEventRow {
  id?: number;
  request_id: string;
  ts: string;
  client_ip: string;
  user: string | null;
  host: string;
  site: string;
  kind: "prompt" | "file";
  file_name: string | null;
  entity_counts: Record<string, number>;
  findings?: DpdpFinding[];
  masked_text: string | null;
  synthetic_text?: string | null;
  reason?: string;
  outcome: DpdpOutcome;
  mask_mode: DpdpMaskMode;
  stage?: string;
  parent_request_id?: string | null;
  pi_request_id?: string | null;
  pi_verdict?: string | null;
  pi_reason?: string | null;
  latency_ms?: number | null;
  created_at?: string;
}
