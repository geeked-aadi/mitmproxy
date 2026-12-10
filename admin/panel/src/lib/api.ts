/** Data access: queries, realtime subscriptions, admin actions, audit entries. */

import type { RealtimeChannel } from "@supabase/supabase-js";
import { supabase, RECENT_LIMIT } from "./supabase";
import { isCompleteRequest, matchesClassifierFilter } from "./format";
import type {
  ActivityRow,
  AdminAction,
  AdminSession,
  BlockedRow,
  CreditEvent,
  DpdpEventRow,
  DpdpMaskMode,
  FlagRow,
  GatewayStatusRow,
  RequestFilters,
  RequestRow,
  UserRow,
  Verdict,
} from "../types";

export interface RequestQuery {
  filters: RequestFilters;
  limit?: number;
}

type FilterBuilder = {
  ilike: (column: string, pattern: string) => FilterBuilder;
  eq: (column: string, value: unknown) => FilterBuilder;
  gt: (column: string, value: number) => FilterBuilder;
  gte: (column: string, value: string) => FilterBuilder;
  lte: (column: string, value: string) => FilterBuilder;
  or: (filters: string) => FilterBuilder;
};

function applyFilters<T>(query: T, filters: RequestFilters): T {
  let q = query as unknown as FilterBuilder;
  q = q.or("verdict.neq.ALLOW,reason.not.like.unscanned:%");
  if (filters.classifier === "hide_zero") {
    q = q.or("verdict.neq.ALLOW,tier1.gt.0,tier2.gt.0");
  } else if (filters.classifier === "nonzero") {
    q = q.or("tier1.gt.0,tier2.gt.0");
  }
  if (filters.ip.trim()) q = q.ilike("client_ip", `%${filters.ip.trim()}%`);
  if (filters.user.trim()) q = q.ilike("user", `%${filters.user.trim()}%`);
  if (filters.host.trim()) q = q.ilike("host", `%${filters.host.trim()}%`);
  if (filters.kind) q = q.eq("kind", filters.kind);
  if (filters.verdict) q = q.eq("verdict", filters.verdict);
  if (filters.dateFrom) q = q.gte("ts", new Date(filters.dateFrom).toISOString());
  if (filters.dateTo) q = q.lte("ts", new Date(filters.dateTo).toISOString());
  if (filters.hash.trim()) q = q.eq("file->>sha256", filters.hash.trim().toLowerCase());
  return q as unknown as T;
}

/** Recent history by normal query. The panel calls this first, then subscribes. */
export async function fetchRecent(filters: RequestFilters, limit = RECENT_LIMIT): Promise<RequestRow[]> {
  let query = supabase()
    .from("requests")
    .select("*")
    .order("ts", { ascending: false })
    .limit(limit);
  query = applyFilters(query, filters);
  const { data, error } = await query;
  if (error) throw new Error(error.message);
  return ((data ?? []) as RequestRow[]).filter(
    (row) => isCompleteRequest(row) && matchesClassifierFilter(row, filters.classifier),
  );
}

export async function fetchRequest(requestId: string): Promise<RequestRow | null> {
  const { data, error } = await supabase()
    .from("requests")
    .select("*")
    .eq("request_id", requestId)
    .maybeSingle();
  if (error) throw new Error(error.message);
  return (data as RequestRow | null) ?? null;
}

export async function fetchUser(ip: string): Promise<UserRow | null> {
  const { data, error } = await supabase().from("users").select("*").eq("ip", ip).maybeSingle();
  if (error) throw new Error(error.message);
  return (data as UserRow | null) ?? null;
}

export async function fetchUsers(): Promise<UserRow[]> {
  const { data, error } = await supabase().from("users").select("*").order("user_name");
  if (error) throw new Error(error.message);
  return (data ?? []) as UserRow[];
}

export async function fetchRequestsForIp(ip: string, limit = 200): Promise<RequestRow[]> {
  const { data, error } = await supabase()
    .from("requests")
    .select("*")
    .eq("client_ip", ip)
    .or("verdict.neq.ALLOW,reason.not.like.unscanned:%")
    .order("ts", { ascending: false })
    .limit(limit);
  if (error) throw new Error(error.message);
  return ((data ?? []) as RequestRow[]).filter(isCompleteRequest);
}

export async function fetchFlagsForIp(ip: string, limit = 200): Promise<FlagRow[]> {
  const { data, error } = await supabase()
    .from("flags")
    .select("*")
    .eq("client_ip", ip)
    .order("ts", { ascending: false })
    .limit(limit);
  if (error) throw new Error(error.message);
  return (data ?? []) as FlagRow[];
}

export async function fetchCreditForIp(ip: string, limit = 200): Promise<CreditEvent[]> {
  const { data, error } = await supabase()
    .from("credit_events")
    .select("*")
    .eq("client_ip", ip)
    .order("ts", { ascending: false })
    .limit(limit);
  if (error) throw new Error(error.message);
  return (data ?? []) as CreditEvent[];
}

export async function fetchIpsForUser(user: string): Promise<ActivityRow[]> {
  const { data, error } = await supabase()
    .from("user_activity")
    .select("*")
    .eq("user", user)
    .order("last_seen", { ascending: false });
  if (error) throw new Error(error.message);
  return (data ?? []) as ActivityRow[];
}

export async function fetchActivity(windowMinutes: number): Promise<ActivityRow[]> {
  const since = new Date(Date.now() - windowMinutes * 60_000).toISOString();
  const { data, error } = await supabase()
    .from("user_activity")
    .select("*")
    .gte("last_seen", since)
    .order("last_seen", { ascending: false });
  if (error) throw new Error(error.message);
  return (data ?? []) as ActivityRow[];
}

export async function fetchOnlineWindow(): Promise<number> {
  const { data, error } = await supabase()
    .from("app_settings")
    .select("value")
    .eq("key", "online_window_minutes")
    .maybeSingle();
  if (error) throw new Error(error.message);
  const value = data?.value as unknown;
  return typeof value === "number" ? value : 5;
}

export async function setOnlineWindow(minutes: number, session: AdminSession): Promise<void> {
  const { error } = await supabase()
    .from("app_settings")
    .upsert(
      {
        key: "online_window_minutes",
        value: minutes,
        updated_at: new Date().toISOString(),
        updated_by: session.userId,
      },
      { onConflict: "key" },
    );
  if (error) throw new Error(error.message);
  await logAdminAction(session, "update_settings", {
    note: `online window = ${minutes} min`,
    metadata: { key: "online_window_minutes", value: minutes },
  });
}

export async function fetchBlocked(): Promise<BlockedRow[]> {
  const { data, error } = await supabase()
    .from("blocked_users")
    .select("*")
    .eq("active", true)
    .order("blocked_at", { ascending: false });
  if (error) throw new Error(error.message);
  return (data ?? []) as BlockedRow[];
}

export async function isBlocked(ip: string): Promise<boolean> {
  const { data, error } = await supabase()
    .from("blocked_users")
    .select("ip,active")
    .eq("ip", ip)
    .maybeSingle();
  if (error) throw new Error(error.message);
  return Boolean(data?.active);
}

export async function blockUser(
  session: AdminSession,
  ip: string,
  user: string | null,
  reason: string,
  notes = "",
): Promise<void> {
  const now = new Date().toISOString();
  const { error } = await supabase().from("blocked_users").upsert(
    {
      ip,
      user,
      reason: reason || "blocked by administrator",
      active: true,
      blocked_by: session.userId,
      blocked_at: now,
      unblocked_by: null,
      unblocked_at: null,
      notes,
    },
    { onConflict: "ip" },
  );
  if (error) throw new Error(error.message);
  await logAdminAction(session, "block_user", { targetIp: ip, targetUser: user, note: reason });
}

export async function unblockUser(
  session: AdminSession,
  ip: string,
  user: string | null,
  note = "",
): Promise<void> {
  const now = new Date().toISOString();
  const { error } = await supabase()
    .from("blocked_users")
    .update({ active: false, unblocked_by: session.userId, unblocked_at: now })
    .eq("ip", ip);
  if (error) throw new Error(error.message);
  await logAdminAction(session, "unblock_user", { targetIp: ip, targetUser: user, note });
}

export async function saveUserNotes(
  session: AdminSession,
  ip: string,
  notes: string,
): Promise<void> {
  const { error } = await supabase()
    .from("users")
    .update({ notes, updated_at: new Date().toISOString() })
    .eq("ip", ip);
  if (error) throw new Error(error.message);
  await logAdminAction(session, "edit_user_notes", { targetIp: ip, note: notes.slice(0, 200) });
}

export async function markFlagReviewed(
  session: AdminSession,
  flagId: number,
  requestId: string,
): Promise<void> {
  const { error } = await supabase()
    .from("flags")
    .update({ reviewed: true, reviewed_by: session.userId, reviewed_at: new Date().toISOString() })
    .eq("id", flagId);
  if (error) throw new Error(error.message);
  await logAdminAction(session, "review_flag", { requestId });
}

/** Every view of flagged content writes one admin_actions row. */
export async function logAdminAction(
  session: AdminSession | null,
  action: AdminAction["action"] | string,
  opts: {
    targetIp?: string | null;
    targetUser?: string | null;
    requestId?: string | null;
    note?: string;
    metadata?: Record<string, unknown>;
  } = {},
): Promise<void> {
  const { error } = await supabase().from("admin_actions").insert({
    actor_id: session?.userId ?? null,
    actor_email: session?.email ?? null,
    action,
    target_ip: opts.targetIp ?? null,
    target_user: opts.targetUser ?? null,
    request_id: opts.requestId ?? null,
    note: opts.note ?? null,
    metadata: opts.metadata ?? {},
  });
  // A failed audit write must be visible but must not block the panel from rendering.
  if (error) console.error("admin_actions insert failed", error.message);
}

export async function fetchAdminActions(limit = 100): Promise<AdminAction[]> {
  const { data, error } = await supabase()
    .from("admin_actions")
    .select("*")
    .order("ts", { ascending: false })
    .limit(limit);
  if (error) throw new Error(error.message);
  return (data ?? []) as AdminAction[];
}

export async function fetchGatewayStatus(limit = 20): Promise<GatewayStatusRow[]> {
  const { data, error } = await supabase()
    .from("gateway_status")
    .select("*")
    .order("ts", { ascending: false })
    .limit(limit);
  if (error) throw new Error(error.message);
  return (data ?? []) as GatewayStatusRow[];
}

export function subscribeGatewayStatus(onInsert: (row: GatewayStatusRow) => void): () => void {
  const client = supabase();
  realtimeChannelSeq += 1;
  const channel: RealtimeChannel = client
    .channel(`gateway-status-${realtimeChannelSeq}`)
    .on(
      "postgres_changes",
      { event: "INSERT", schema: "public", table: "gateway_status" },
      (payload) => onInsert(payload.new as GatewayStatusRow),
    )
    .subscribe();
  return () => {
    void client.removeChannel(channel);
  };
}

export interface RealtimeHandlers {
  onRequest: (row: RequestRow, event: "INSERT" | "UPDATE") => void;
  onFlag: (row: FlagRow, event: "INSERT" | "UPDATE") => void;
  onActivity: (row: ActivityRow, event: "INSERT" | "UPDATE") => void;
  onStatus?: (status: "SUBSCRIBED" | "CHANNEL_ERROR" | "TIMED_OUT" | "CLOSED") => void;
}

let realtimeChannelSeq = 0;

/** Subscribe to inserts/updates on requests, flags and user_activity. */
export function subscribeRealtime(handlers: RealtimeHandlers): () => void {
  const client = supabase();
  realtimeChannelSeq += 1;
  const channel: RealtimeChannel = client
    .channel(`admin-live-${realtimeChannelSeq}`)
    .on(
      "postgres_changes",
      { event: "INSERT", schema: "public", table: "requests" },
      (payload) => handlers.onRequest(payload.new as RequestRow, "INSERT"),
    )
    .on(
      "postgres_changes",
      { event: "UPDATE", schema: "public", table: "requests" },
      (payload) => handlers.onRequest(payload.new as RequestRow, "UPDATE"),
    )
    .on(
      "postgres_changes",
      { event: "INSERT", schema: "public", table: "flags" },
      (payload) => handlers.onFlag(payload.new as FlagRow, "INSERT"),
    )
    .on(
      "postgres_changes",
      { event: "UPDATE", schema: "public", table: "flags" },
      (payload) => handlers.onFlag(payload.new as FlagRow, "UPDATE"),
    )
    .on(
      "postgres_changes",
      { event: "INSERT", schema: "public", table: "user_activity" },
      (payload) => handlers.onActivity(payload.new as ActivityRow, "INSERT"),
    )
    .on(
      "postgres_changes",
      { event: "UPDATE", schema: "public", table: "user_activity" },
      (payload) => handlers.onActivity(payload.new as ActivityRow, "UPDATE"),
    )
    .subscribe((status) => {
      handlers.onStatus?.(status as "SUBSCRIBED" | "CHANNEL_ERROR" | "TIMED_OUT" | "CLOSED");
    });

  return () => {
    void client.removeChannel(channel);
  };
}

export function verdictClass(verdict: Verdict): string {
  return verdict === "BLOCK" ? "v-block" : verdict === "FLAG" ? "v-flag" : "v-allow";
}

export async function fetchDpdpSettings(): Promise<{ enabled: boolean; maskMode: DpdpMaskMode }> {
  const { data, error } = await supabase()
    .from("app_settings")
    .select("key,value")
    .in("key", ["dpdp_enabled", "dpdp_mask_mode"]);
  if (error) throw new Error(error.message);
  let enabled = true;
  let maskMode: DpdpMaskMode = "MASK";
  for (const row of data ?? []) {
    if (row.key === "dpdp_enabled") {
      if (typeof row.value === "boolean") enabled = row.value;
      else if (typeof row.value === "string") enabled = row.value.toLowerCase() !== "false";
    } else if (row.key === "dpdp_mask_mode" && typeof row.value === "string") {
      const up = row.value.trim().toUpperCase().replace(/^"|"$/g, "");
      if (up === "MASK" || up === "TOKENIZE") maskMode = up;
    }
  }
  return { enabled, maskMode };
}

export async function setDpdpEnabled(enabled: boolean, session: AdminSession): Promise<void> {
  const { error } = await supabase()
    .from("app_settings")
    .upsert(
      {
        key: "dpdp_enabled",
        value: enabled,
        updated_at: new Date().toISOString(),
        updated_by: session.userId,
      },
      { onConflict: "key" },
    );
  if (error) throw new Error(error.message);
  await logAdminAction(session, "update_settings", {
    note: `dpdp_enabled = ${enabled}`,
    metadata: { key: "dpdp_enabled", value: enabled },
  });
}

export async function setDpdpMaskMode(maskMode: DpdpMaskMode, session: AdminSession): Promise<void> {
  const { error } = await supabase()
    .from("app_settings")
    .upsert(
      {
        key: "dpdp_mask_mode",
        value: maskMode,
        updated_at: new Date().toISOString(),
        updated_by: session.userId,
      },
      { onConflict: "key" },
    );
  if (error) throw new Error(error.message);
  await logAdminAction(session, "update_settings", {
    note: `dpdp_mask_mode = ${maskMode}`,
    metadata: { key: "dpdp_mask_mode", value: maskMode },
  });
}

export async function fetchDpdpEvents(limit = 150): Promise<DpdpEventRow[]> {
  const { data, error } = await supabase()
    .from("dpdp_events")
    .select("*")
    .order("ts", { ascending: false })
    .limit(limit);
  if (error) throw new Error(error.message);
  return (data ?? []) as DpdpEventRow[];
}

export function subscribeDpdpEvents(onEvent: (row: DpdpEventRow) => void): () => void {
  const client = supabase();
  realtimeChannelSeq += 1;
  const channel: RealtimeChannel = client
    .channel(`dpdp-events-${realtimeChannelSeq}`)
    .on(
      "postgres_changes",
      { event: "INSERT", schema: "public", table: "dpdp_events" },
      (payload) => onEvent(payload.new as DpdpEventRow),
    )
    .on(
      "postgres_changes",
      { event: "UPDATE", schema: "public", table: "dpdp_events" },
      (payload) => onEvent(payload.new as DpdpEventRow),
    )
    .subscribe();
  return () => {
    void client.removeChannel(channel);
  };
}
