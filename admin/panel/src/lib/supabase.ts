/** Supabase client + auth helpers. Only the anon key is used in the browser. */

import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import type { AdminSession } from "../types";

const url = import.meta.env.VITE_SUPABASE_URL as string | undefined;
const anonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined;

export const RECENT_LIMIT = Number(import.meta.env.VITE_RECENT_LIMIT ?? "200");
export const POLL_FALLBACK_MS = Number(import.meta.env.VITE_POLL_FALLBACK_MS ?? "15000");

export class ConfigError extends Error {}

export function createSupabase(): SupabaseClient {
  if (!url || !anonKey) {
    throw new ConfigError(
      "VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY must be set in admin/panel/.env",
    );
  }
  return createClient(url, anonKey, {
    auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false },
    realtime: { params: { eventsPerSecond: 20 } },
  });
}

let cached: SupabaseClient | null = null;

export function supabase(): SupabaseClient {
  if (!cached) cached = createSupabase();
  return cached;
}

function roleOf(metadata: unknown): string {
  if (!metadata || typeof metadata !== "object") return "";
  const record = metadata as Record<string, unknown>;
  const role = record.role;
  return typeof role === "string" ? role : "";
}

/** Sign in and require the admin role from app_metadata. */
export async function signIn(email: string, password: string): Promise<AdminSession> {
  const client = supabase();
  const { data, error } = await client.auth.signInWithPassword({ email, password });
  if (error) throw new Error(error.message);
  const user = data.user;
  if (!user) throw new Error("No user returned by Supabase Auth");
  const role = roleOf(user.app_metadata);
  if (role !== "admin") {
    await client.auth.signOut();
    throw new Error("This account is not an administrator.");
  }
  return { userId: user.id, email: user.email ?? email, role };
}

export async function signOut(): Promise<void> {
  await supabase().auth.signOut();
}

export async function currentSession(): Promise<AdminSession | null> {
  const { data } = await supabase().auth.getSession();
  const user = data.session?.user;
  if (!user) return null;
  const role = roleOf(user.app_metadata);
  if (role !== "admin") return null;
  return { userId: user.id, email: user.email ?? "", role };
}
