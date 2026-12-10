/** App shell: login gate, tabs, live feed, user blocking, detail and user drawers. */

import { useCallback, useEffect, useMemo, useState } from "react";
import { ConfigError, supabase } from "./lib/supabase";
import { fetchBlocked, fetchDpdpSettings, unblockUser } from "./lib/api";
import { Login, SignOutButton } from "./components/Login";
import { RequestTable } from "./components/RequestTable";
import { RequestDetail } from "./components/RequestDetail";
import { UserPage } from "./components/UserPage";
import { OnlineUsers } from "./components/OnlineUsers";
import { BlockedUsers } from "./components/BlockedUsers";
import { BlockUserModal, type BlockTarget } from "./components/BlockUserModal";
import { AuditLog } from "./components/AuditLog";
import { ServerHealth } from "./components/ServerHealth";
import { DpdpSettingsPage } from "./components/DpdpSettingsPage";
import { useRequestFeed } from "./hooks/useRequestFeed";
import type { AdminSession, BlockedRow, DpdpMaskMode, RequestFilters, RequestRow } from "./types";
import { EMPTY_FILTERS } from "./types";

type Tab = "requests" | "dpdp" | "online" | "blocked" | "health" | "audit";

export default function App() {
  const [session, setSession] = useState<AdminSession | null>(null);
  const [configError, setConfigError] = useState("");
  const [tab, setTab] = useState<Tab>("requests");
  const [filters, setFilters] = useState<RequestFilters>(EMPTY_FILTERS);
  const [selected, setSelected] = useState<RequestRow | null>(null);
  const [userIp, setUserIp] = useState<string | null>(null);
  const [blockedMap, setBlockedMap] = useState<Record<string, BlockedRow>>({});
  const [blockTarget, setBlockTarget] = useState<BlockTarget | null>(null);
  const [busyBlockIp, setBusyBlockIp] = useState<string | null>(null);
  const [blockError, setBlockError] = useState("");
  const [dpdpEnabled, setDpdpEnabled] = useState(true);
  const [dpdpMaskMode, setDpdpMaskMode] = useState<DpdpMaskMode>("MASK");
  const [busyDpdp, setBusyDpdp] = useState(false);

  const feed = useRequestFeed(filters, Boolean(session));

  const loadBlocked = useCallback(async () => {
    if (!session) return;
    try {
      const rows = await fetchBlocked();
      const map: Record<string, BlockedRow> = {};
      for (const row of rows) {
        map[row.ip] = row;
      }
      setBlockedMap(map);
      setBlockError("");
    } catch (exc) {
      setBlockError(exc instanceof Error ? exc.message : String(exc));
    }
  }, [session]);

  useEffect(() => {
    if (!session) {
      setBlockedMap({});
      return;
    }
    void loadBlocked();
  }, [session, loadBlocked, tab]);

  useEffect(() => {
    if (!session) return;
    setBusyDpdp(true);
    void fetchDpdpSettings()
      .then(({ enabled, maskMode }) => {
        setDpdpEnabled(enabled);
        setDpdpMaskMode(maskMode);
      })
      .catch(() => {})
      .finally(() => setBusyDpdp(false));
  }, [session]);

  const blockedRows = useMemo(
    () =>
      Object.values(blockedMap).sort((a, b) =>
        a.blocked_at < b.blocked_at ? 1 : -1,
      ),
    [blockedMap],
  );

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

  const handleBlockChanged = useCallback((ip: string, row: BlockedRow | null) => {
    setBlockedMap((prev) => {
      const next = { ...prev };
      if (row) next[ip] = row;
      else delete next[ip];
      return next;
    });
  }, []);

  const openBlockModal = useCallback(
    (ip: string, user: string | null, suggestedReason?: string, editableIp = false) => {
      setBlockTarget({ ip, user, suggestedReason, editableIp });
    },
    [],
  );

  const handleUnblockUser = useCallback(
    async (ip: string, user: string | null) => {
      if (!session) return;
      setBusyBlockIp(ip);
      setBlockError("");
      try {
        await unblockUser(session, ip, user, "unblocked from admin panel");
        handleBlockChanged(ip, null);
      } catch (exc) {
        setBlockError(exc instanceof Error ? exc.message : String(exc));
      } finally {
        setBusyBlockIp(null);
      }
    },
    [session, handleBlockChanged],
  );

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
            <button type="button" className={tab === "dpdp" ? "tab active" : "tab"} onClick={() => setTab("dpdp")}>
              DPDP Layer
            </button>
            <button type="button" className={tab === "online" ? "tab active" : "tab"} onClick={() => setTab("online")}>
              Online
            </button>
            <button type="button" className={tab === "blocked" ? "tab active" : "tab"} onClick={() => setTab("blocked")}>
              Blocked{blockedRows.length > 0 ? ` (${blockedRows.length})` : ""}
            </button>
            <button type="button" className={tab === "health" ? "tab active" : "tab"} onClick={() => setTab("health")}>
              Server Health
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
              setBlockTarget(null);
            }}
          />
        </div>
      </header>

      {blockError && <p className="error">{blockError}</p>}

      {tab === "requests" && (
        <>
          <RequestTable
            rows={feed.rows}
            filters={filters}
            onFilters={setFilters}
            onSelect={setSelected}
            onOpenUser={(ip) => {
              setUserIp(ip);
              setSelected(null);
            }}
            blockedIps={blockedMap}
            onBlockUser={(ip, user, reason) => openBlockModal(ip, user, reason)}
            onUnblockUser={handleUnblockUser}
            busyBlockIp={busyBlockIp}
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
              blockedRow={blockedMap[selected.client_ip] ?? null}
              busyBlock={busyBlockIp === selected.client_ip}
              onBlockUser={(ip, user, reason) => openBlockModal(ip, user, reason)}
              onUnblockUser={handleUnblockUser}
              onClose={() => setSelected(null)}
              onOpenUser={(ip) => {
                setUserIp(ip);
                setSelected(null);
              }}
            />
          )}
        </>
      )}

      {tab === "online" && (
        <OnlineUsers
          session={session}
          onOpenUser={setUserIp}
          blockedIps={blockedMap}
          onBlockUser={(ip, user) => openBlockModal(ip, user)}
          onUnblockUser={handleUnblockUser}
          busyBlockIp={busyBlockIp}
        />
      )}

      {tab === "blocked" && (
        <BlockedUsers
          blockedRows={blockedRows}
          onOpenUser={setUserIp}
          onBlockNew={() => openBlockModal("", null, "Blocked by administrator", true)}
          onUnblock={handleUnblockUser}
          busyIp={busyBlockIp}
          error={blockError}
        />
      )}

      {tab === "health" && <ServerHealth />}

      {tab === "dpdp" && (
        <DpdpSettingsPage
          session={session}
          dpdpEnabled={dpdpEnabled}
          dpdpMaskMode={dpdpMaskMode}
          busyToggle={busyDpdp}
          onSettingsChange={(enabled, maskMode) => {
            setDpdpEnabled(enabled);
            setDpdpMaskMode(maskMode);
          }}
        />
      )}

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
          onBlockChanged={handleBlockChanged}
        />
      )}

      {blockTarget && (
        <BlockUserModal
          target={blockTarget}
          session={session}
          onClose={() => setBlockTarget(null)}
          onBlocked={(row) => {
            handleBlockChanged(row.ip, row);
            setBlockTarget(null);
          }}
        />
      )}
    </main>
  );
}
