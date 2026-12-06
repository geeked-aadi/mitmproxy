-- Phase 2: Connection modes (server_settings), per-device management (devices),
-- RLS (admin-only), Realtime, and admin_actions audit triggers.

DO $$ BEGIN
    CREATE TYPE connection_mode AS ENUM ('proxy', 'wireguard', 'both');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE apply_status AS ENUM ('applied', 'pending', 'failed', 'rolled_back');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE device_kind AS ENUM ('proxy_ip', 'wireguard');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE device_status AS ENUM ('active', 'pending', 'revoked');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS server_settings (
    id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    desired_mode connection_mode NOT NULL DEFAULT 'proxy',
    applied_mode connection_mode,
    apply_status apply_status NOT NULL DEFAULT 'applied',
    last_error text,
    desired_by text,
    desired_at timestamptz NOT NULL DEFAULT now(),
    applied_at timestamptz,
    bind_addresses jsonb NOT NULL DEFAULT '["127.0.0.1"]'::jsonb,
    pac_url text
);

INSERT INTO server_settings (id, desired_mode, applied_mode, apply_status)
VALUES (1, 'proxy', 'proxy', 'applied')
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS devices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_name text NOT NULL,
    label text NOT NULL,
    kind device_kind NOT NULL,
    ip inet,
    wg_public_key text,
    wg_port integer,
    status device_status NOT NULL DEFAULT 'active',
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    last_seen timestamptz
);

CREATE INDEX IF NOT EXISTS idx_devices_user_name ON devices (user_name);
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices (status);

-- Audit trigger: any change to server_settings.desired_mode or devices writes admin_actions.
CREATE OR REPLACE FUNCTION log_connection_admin_action()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    IF TG_TABLE_NAME = 'server_settings' THEN
        IF OLD.desired_mode IS DISTINCT FROM NEW.desired_mode THEN
            INSERT INTO admin_actions (action_type, target, details, actor)
            VALUES (
                'connection_mode_change',
                'server_settings:1',
                jsonb_build_object('from', OLD.desired_mode, 'to', NEW.desired_mode),
                COALESCE(NEW.desired_by, current_user)
            );
        END IF;
        RETURN NEW;
    ELSIF TG_TABLE_NAME = 'devices' THEN
        INSERT INTO admin_actions (action_type, target, details, actor)
        VALUES (
            'device_' || lower(TG_OP),
            COALESCE(NEW.id::text, OLD.id::text),
            jsonb_build_object(
                'user_name', COALESCE(NEW.user_name, OLD.user_name),
                'kind', COALESCE(NEW.kind::text, OLD.kind::text),
                'status', COALESCE(NEW.status::text, OLD.status::text)
            ),
            COALESCE(NEW.created_by, current_user)
        );
        RETURN COALESCE(NEW, OLD);
    END IF;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_server_settings_audit ON server_settings;
CREATE TRIGGER trg_server_settings_audit
    AFTER UPDATE ON server_settings
    FOR EACH ROW
    EXECUTE FUNCTION log_connection_admin_action();

DROP TRIGGER IF EXISTS trg_devices_audit ON devices;
CREATE TRIGGER trg_devices_audit
    AFTER INSERT OR UPDATE OR DELETE ON devices
    FOR EACH ROW
    EXECUTE FUNCTION log_connection_admin_action();

-- RLS: admin-only (supervisor uses service_role key which bypasses RLS)
ALTER TABLE server_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE devices ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS server_settings_admin_all ON server_settings;
CREATE POLICY server_settings_admin_all ON server_settings
    FOR ALL
    USING (auth.jwt() ->> 'role' = 'admin' OR (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
    WITH CHECK (auth.jwt() ->> 'role' = 'admin' OR (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

DROP POLICY IF EXISTS devices_admin_all ON devices;
CREATE POLICY devices_admin_all ON devices
    FOR ALL
    USING (auth.jwt() ->> 'role' = 'admin' OR (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
    WITH CHECK (auth.jwt() ->> 'role' = 'admin' OR (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

-- Realtime
ALTER PUBLICATION supabase_realtime ADD TABLE server_settings;
ALTER PUBLICATION supabase_realtime ADD TABLE devices;
