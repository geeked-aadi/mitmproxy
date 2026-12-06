-- Phase 1 (LAN Proxy Only): Schema groundwork for desired_paths / applied_paths
-- and devices.kind ('lan_ip', 'tailscale', 'wireguard').
-- Keeps old desired_mode / applied_mode columns intact until nothing uses them.

DO $$ BEGIN
    ALTER TYPE device_kind ADD VALUE IF NOT EXISTS 'lan_ip';
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TYPE device_kind ADD VALUE IF NOT EXISTS 'tailscale';
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

ALTER TABLE server_settings
    ADD COLUMN IF NOT EXISTS desired_paths jsonb NOT NULL DEFAULT '{"lan_proxy": true, "tailscale_proxy": false, "wireguard": false}'::jsonb,
    ADD COLUMN IF NOT EXISTS applied_paths jsonb NOT NULL DEFAULT '{"lan_proxy": true, "tailscale_proxy": false, "wireguard": false}'::jsonb;

-- Migrate existing desired_mode / applied_mode values into desired_paths / applied_paths
UPDATE server_settings
SET
    desired_paths = jsonb_build_object(
        'lan_proxy', (desired_mode IN ('proxy', 'both')),
        'tailscale_proxy', false,
        'wireguard', (desired_mode IN ('wireguard', 'both'))
    ),
    applied_paths = jsonb_build_object(
        'lan_proxy', (applied_mode IN ('proxy', 'both')),
        'tailscale_proxy', false,
        'wireguard', (applied_mode IN ('wireguard', 'both'))
    )
WHERE id = 1;

-- Rename existing proxy_ip rows to lan_ip
UPDATE devices
SET kind = 'lan_ip'
WHERE kind::text = 'proxy_ip';
