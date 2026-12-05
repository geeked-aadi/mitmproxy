/** Shared types mirroring the frozen contracts in the project abstract. */

export type Site = "chatgpt" | "claude" | "gemini" | "api";
export type Kind = "prompt" | "file";
export type Verdict = "ALLOW" | "FLAG" | "BLOCK";
export type Action = "forward" | "warn_forward" | "synthetic_reply" | "403";
export type Mode = "MONITOR" | "ENFORCE";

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
  signals: Signal[];
  verdict: Verdict;
  action: Action;
  latency_ms: number | null;
  reason: string;
  bad_credit: number;
  bad_credit_delta: number;
  excerpt: string | null;
  synthetic_text: string | null;
  prev_hash: string;
  audit_hash: string;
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
