-- Nustech Logserver PostgreSQL schema.
-- Safe to re-run: creates missing objects and adds application columns to older installs.

CREATE TABLE IF NOT EXISTS routers (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    identity VARCHAR(150),
    management_ip INET NOT NULL UNIQUE,
    syslog_source_ip INET,
    api_port INTEGER NOT NULL DEFAULT 8728,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    pppoe_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    static_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    nat_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    nat_router_id BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ
);

ALTER TABLE routers ADD COLUMN IF NOT EXISTS identity VARCHAR(150);
ALTER TABLE routers ADD COLUMN IF NOT EXISTS syslog_source_ip INET;
ALTER TABLE routers ADD COLUMN IF NOT EXISTS api_port INTEGER NOT NULL DEFAULT 8728;
ALTER TABLE routers ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE routers ADD COLUMN IF NOT EXISTS pppoe_enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE routers ADD COLUMN IF NOT EXISTS static_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE routers ADD COLUMN IF NOT EXISTS nat_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE routers ADD COLUMN IF NOT EXISTS nat_router_id BIGINT;
ALTER TABLE routers ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE routers ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'routers_nat_router_id_fkey') THEN
        ALTER TABLE routers ADD CONSTRAINT routers_nat_router_id_fkey
            FOREIGN KEY (nat_router_id) REFERENCES routers(id) ON DELETE SET NULL;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS dashboard_users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'user')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS user_router_access (
    user_id BIGINT NOT NULL REFERENCES dashboard_users(id) ON DELETE CASCADE,
    router_id BIGINT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, router_id)
);

CREATE TABLE IF NOT EXISTS router_api_credentials (
    router_id BIGINT PRIMARY KEY REFERENCES routers(id) ON DELETE CASCADE,
    api_username VARCHAR(150) NOT NULL,
    encrypted_password BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS pppoe_users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(150) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS pppoe_sessions (
    id BIGSERIAL PRIMARY KEY,
    router_id BIGINT NOT NULL REFERENCES routers(id),
    user_id BIGINT REFERENCES pppoe_users(id),
    username VARCHAR(150) NOT NULL,
    mac_address VARCHAR(17),
    assigned_ip INET,
    assigned_ipv4 INET,
    assigned_ipv6 INET,
    external_session_id VARCHAR(150),
    authentication_source VARCHAR(20),
    started_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    termination_cause VARCHAR(150),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE pppoe_sessions ADD COLUMN IF NOT EXISTS assigned_ipv4 INET;
ALTER TABLE pppoe_sessions ADD COLUMN IF NOT EXISTS assigned_ipv6 INET;
CREATE INDEX IF NOT EXISTS idx_sessions_username ON pppoe_sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_ip ON pppoe_sessions(assigned_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_ipv4 ON pppoe_sessions(assigned_ipv4);
CREATE INDEX IF NOT EXISTS idx_sessions_ipv6 ON pppoe_sessions(assigned_ipv6);
CREATE INDEX IF NOT EXISTS idx_sessions_mac ON pppoe_sessions(mac_address);
CREATE INDEX IF NOT EXISTS idx_sessions_started ON pppoe_sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_sessions_router_active ON pppoe_sessions(router_id, ended_at);
CREATE UNIQUE INDEX IF NOT EXISTS uq_pppoe_sessions_active_external
    ON pppoe_sessions(router_id, external_session_id)
    WHERE ended_at IS NULL AND external_session_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS traffic_flows (
    id BIGSERIAL PRIMARY KEY,
    router_id BIGINT NOT NULL REFERENCES routers(id),
    session_id BIGINT REFERENCES pppoe_sessions(id),
    pppoe_username VARCHAR(150),
    mac_address VARCHAR(17),
    pppoe_ip INET,
    source_ip INET NOT NULL,
    source_port INTEGER,
    destination_ip INET NOT NULL,
    destination_port INTEGER,
    protocol VARCHAR(20),
    packets BIGINT NOT NULL DEFAULT 0,
    bytes BIGINT NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_flows_username ON traffic_flows(pppoe_username);
CREATE INDEX IF NOT EXISTS idx_flows_source ON traffic_flows(source_ip);
CREATE INDEX IF NOT EXISTS idx_flows_destination ON traffic_flows(destination_ip);
CREATE INDEX IF NOT EXISTS idx_flows_time ON traffic_flows(started_at);
CREATE INDEX IF NOT EXISTS idx_flows_router_time ON traffic_flows(router_id, started_at);

CREATE TABLE IF NOT EXISTS router_events (
    id BIGSERIAL PRIMARY KEY,
    router_id BIGINT REFERENCES routers(id),
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_time TIMESTAMPTZ,
    facility VARCHAR(50),
    severity VARCHAR(30),
    topic VARCHAR(150),
    message TEXT NOT NULL,
    source_ip INET,
    raw_message TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_time ON router_events(received_at);
CREATE INDEX IF NOT EXISTS idx_events_router ON router_events(router_id, received_at);

CREATE TABLE IF NOT EXISTS collection_status (
    id BIGSERIAL PRIMARY KEY,
    router_id BIGINT NOT NULL REFERENCES routers(id),
    collector_name VARCHAR(100) NOT NULL,
    last_success TIMESTAMPTZ,
    last_error TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'UNKNOWN',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(router_id, collector_name)
);

CREATE TABLE IF NOT EXISTS router_nat_addresses (
    id BIGSERIAL PRIMARY KEY,
    router_id BIGINT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
    public_ip INET NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    observations BIGINT NOT NULL DEFAULT 1,
    UNIQUE(router_id, public_ip)
);
CREATE INDEX IF NOT EXISTS idx_nat_addresses_last_seen ON router_nat_addresses(last_seen);

CREATE TABLE IF NOT EXISTS traffic_log_checkpoints (
    router_id BIGINT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
    collector_name VARCHAR(100) NOT NULL,
    file_path TEXT NOT NULL,
    device_id BIGINT NOT NULL,
    inode BIGINT NOT NULL,
    file_offset BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (router_id, collector_name, file_path)
);

CREATE TABLE IF NOT EXISTS router_event_file_state (
    file_device BIGINT NOT NULL,
    file_inode BIGINT NOT NULL,
    router_id BIGINT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
    source_ip INET NOT NULL,
    file_path TEXT NOT NULL,
    offset_bytes BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (file_device, file_inode)
);

CREATE INDEX IF NOT EXISTS idx_events_topic_time ON router_events(topic, received_at);
CREATE INDEX IF NOT EXISTS idx_sessions_router_user_time ON pppoe_sessions(router_id, username, started_at DESC);
