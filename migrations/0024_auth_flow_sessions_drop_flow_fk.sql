-- Built-in authentication flows (e.g. browser-default) are defined in code with
-- deterministic synthetic UUIDs and are not necessarily persisted in `auth_flows`.
ALTER TABLE auth_flow_sessions
    DROP CONSTRAINT IF EXISTS auth_flow_sessions_flow_id_fkey;
