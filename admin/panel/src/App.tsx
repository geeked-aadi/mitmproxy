/** App shell: login gate, tabs, live feed, detail and user drawers. */

import { useCallback, useState } from "react";
import { ConfigError, supabase } from "./lib/supabase";
import { Login, SignOutButton } from "./components/Login";
import { RequestTable } from "./components/RequestTable";
import { RequestDetail } from "./components/RequestDetail";
import { UserPage } from "./components/UserPage";
import { OnlineUsers } from "./components/OnlineUsers";
import { AuditLog } from "./components/AuditLog";
import { useRequestFeed } from "./hooks/useRequestFeed";
import type { AdminSession, RequestFilters, RequestRow } from "./types";
import { EMPTY_FILTERS } from "./types";

type Tab = "requests" | "online" | "audit";

export default function App() {
  const [session, setSession] = useState<AdminSession | null>(null);
  const [configError, setConfigError] = useState("");
  const [tab, setTab] = useState<Tab>("requests");
  const [filters, setFilters] = useState<RequestFilters>(EMPTY_FILTERS);
  const [selected, setSelected] = useState<RequestRow | null>(null);
  const [userIp, setUserIp] = useState<string | null>(null);

  const feed = useRequestFeed(filters);

  const handleSession = useCallback((next: AdminSession | null) => {
    setSession(next);
    if (next) {
      try {
        supabase();
      } catch (exc) {
        if (exc instanceof ConfigError) setConfigError(exc.message);
        else setConfigError(exc instanceof Error ? exc.message : String(exc));
      }
    }
  }, []);

  if (configError) {
    return (
      <main className="app">
        <h1>Configuration required</h1>
        <p className="error">{configError}</p>
      </main>
    );
  }

  if (!session) {
    return (
      <main className="app">
        <Login onSession={handleSession} />
      </main>
    );
  }

  return (
    <main className="app wide">
      <header className="app-head">
        <div>
          <h1>Prompt Injection Gateway</h1>
          <p className="muted">
            Signed in as {session.email} · <span className="badge">admin</span>
          </p>
        </div>
        <div className="actions">
          <nav className="tabs">
            <button type="button" className={tab === "requests" ? "tab active" : "tab"} onClick={() => setTab("requests")}>
              Requests
            </button>
            <button type="button" className={tab === "online" ? "tab active" : "tab"} onClick={() => setTab("online")}>
              Online
            </button>
            <button type="button" className={tab === "audit" ? "tab active" : "tab"} onClick={() => setTab("audit")}>
              Audit
            </button>
          </nav>
          <SignOutButton
            onSignOut={() => {
              setSession(null);
              setSelected(null);
              setUserIp(null);
            }}
          />
        </div>
      </header>

      {tab === "requests" && (
        <>
          <RequestTable
            rows={feed.rows}
            filters={filters}
            onFilters={setFilters}
            onSelect={setSelected}
            loading={feed.loading}
            error={feed.error}
            live={feed.live}
            lastEventAt={feed.lastEventAt}
            session={session}
          />
          {selected && (
            <RequestDetail
              row={selected}
              session={session}
              onClose={() => setSelected(null)}
              onOpenUser={(ip) => {
                setUserIp(ip);
                setSelected(null);
              }}
            />
          )}
        </>
      )}

      {tab === "online" && <OnlineUsers session={session} onOpenUser={setUserIp} />}
      {tab === "audit" && <AuditLog />}

      {userIp && (
        <UserPage
          ip={userIp}
          session={session}
          onClose={() => setUserIp(null)}
          onSelectRequest={(row) => {
            setSelected(row);
            setUserIp(null);
            setTab("requests");
          }}
        />
      )}
    </main>
  );
}
