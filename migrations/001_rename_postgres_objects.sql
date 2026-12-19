-- Run while connected to the maintenance database (usually postgres),
-- after stopping the web app and all collectors. PostgreSQL cannot rename
-- the database while any other session is connected to it.
\set ON_ERROR_STOP on

SELECT pg_terminate_backend(pid)
FROM pg_stat_activity
WHERE datname = 'stargate_logs'
  AND pid <> pg_backend_pid();

-- psql's \gexec executes each generated ALTER statement outside a transaction.
SELECT format('ALTER DATABASE %I RENAME TO %I', 'stargate_logs', 'nustech_logs')
WHERE EXISTS (SELECT 1 FROM pg_database WHERE datname = 'stargate_logs')
  AND NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'nustech_logs')
\gexec

SELECT format('ALTER ROLE %I RENAME TO %I', 'stargate_log', 'nustech_log')
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stargate_log')
  AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nustech_log')
\gexec

SELECT format('ALTER ROLE %I RENAME TO %I', 'stargate_admin', 'nustech_admin')
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stargate_admin')
  AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nustech_admin')
\gexec
