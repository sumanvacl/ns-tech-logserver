-- Additive/idempotent schema upgrade for an existing database.
-- Run after migration 001 and before starting the updated application.
\set ON_ERROR_STOP on
\ir ../config/schema.sql
