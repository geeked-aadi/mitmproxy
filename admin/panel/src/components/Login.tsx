/** Login gate. Requires a Supabase Auth user whose app_metadata.role is "admin". */

import { useEffect, useState, type FormEvent } from "react";
import { currentSession, signIn, signOut } from "../lib/supabase";
import type { AdminSession } from "../types";

interface Props {
  onSession: (session: AdminSession | null) => void;
}

export function Login({ onSession }: Props) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState(false);

  useEffect(() => {
    currentSession()
      .then((session) => {
        onSession(session);
      })
      .catch(() => onSession(null))
      .finally(() => setChecked(true));
  }, [onSession]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const session = await signIn(email, password);
      onSession(session);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setBusy(false);
    }
  }

  if (!checked) return <p className="muted">Checking session…</p>;

  return (
    <div className="login">
      <h1>Prompt Injection Gateway</h1>
      <p className="muted">Administrator sign-in</p>
      <form onSubmit={submit} className="login-form">
        <label>
          Email
          <input
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
        </label>
        <label>
          Password
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </label>
        {error && <p className="error">{error}</p>}
        <button type="submit" disabled={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
      <button
        type="button"
        className="link"
        onClick={() => {
          void signOut();
          onSession(null);
        }}
        hidden
      >
        Sign out
      </button>
    </div>
  );
}

export function SignOutButton({ onSignOut }: { onSignOut: () => void }) {
  return (
    <button
      type="button"
      className="secondary"
      onClick={() => {
        void signOut();
        onSignOut();
      }}
    >
      Sign out
    </button>
  );
}
