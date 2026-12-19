-- Run while connected to nustech_logs as a PostgreSQL administrator.
-- Both roles need write privileges because collectors insert/update records.
-- The web app's ordinary connection switches itself to read-only mode.
GRANT CONNECT ON DATABASE nustech_logs TO nustech_log, nustech_admin;
GRANT USAGE ON SCHEMA public TO nustech_log, nustech_admin;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO nustech_log, nustech_admin;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO nustech_log, nustech_admin;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO nustech_log, nustech_admin;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO nustech_log, nustech_admin;
