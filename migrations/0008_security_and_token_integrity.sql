-- Security and token integrity hardening.
--
-- CAR-05: approved device codes are single use; `consumed_at` records redemption.
-- SEC-01: enforce tenant isolation for user/group membership and per-client assignments
--         via composite (tenant_id, id) foreign keys.

ALTER TABLE device_codes ADD COLUMN IF NOT EXISTS consumed_at TIMESTAMPTZ;

-- Defensively remove cross-tenant (or dangling) membership rows before adding the
-- composite foreign keys, otherwise the constraints could not be created.
DELETE FROM user_groups ug
WHERE NOT EXISTS (
        SELECT 1 FROM users u WHERE u.id = ug.user_id AND u.tenant_id = ug.tenant_id
    )
   OR NOT EXISTS (
        SELECT 1 FROM groups g WHERE g.id = ug.group_id AND g.tenant_id = ug.tenant_id
    );

DELETE FROM client_users cu
WHERE NOT EXISTS (
        SELECT 1 FROM users u WHERE u.id = cu.user_id AND u.tenant_id = cu.tenant_id
    );

DELETE FROM client_groups cg
WHERE NOT EXISTS (
        SELECT 1 FROM groups g WHERE g.id = cg.group_id AND g.tenant_id = cg.tenant_id
    );

-- Composite uniqueness targets for the composite foreign keys.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'users_tenant_id_id_key' AND conrelid = 'users'::regclass
    ) THEN
        ALTER TABLE users ADD CONSTRAINT users_tenant_id_id_key UNIQUE (tenant_id, id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'groups_tenant_id_id_key' AND conrelid = 'groups'::regclass
    ) THEN
        ALTER TABLE groups ADD CONSTRAINT groups_tenant_id_id_key UNIQUE (tenant_id, id);
    END IF;
END $$;

-- Replace single-column foreign keys with tenant-scoped composite foreign keys.
ALTER TABLE user_groups DROP CONSTRAINT IF EXISTS user_groups_user_id_fkey;
ALTER TABLE user_groups DROP CONSTRAINT IF EXISTS user_groups_group_id_fkey;
ALTER TABLE client_users DROP CONSTRAINT IF EXISTS client_users_user_id_fkey;
ALTER TABLE client_groups DROP CONSTRAINT IF EXISTS client_groups_group_id_fkey;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'user_groups_tenant_user_fkey' AND conrelid = 'user_groups'::regclass
    ) THEN
        ALTER TABLE user_groups
            ADD CONSTRAINT user_groups_tenant_user_fkey
            FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'user_groups_tenant_group_fkey' AND conrelid = 'user_groups'::regclass
    ) THEN
        ALTER TABLE user_groups
            ADD CONSTRAINT user_groups_tenant_group_fkey
            FOREIGN KEY (tenant_id, group_id) REFERENCES groups (tenant_id, id) ON DELETE CASCADE;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'client_users_tenant_user_fkey' AND conrelid = 'client_users'::regclass
    ) THEN
        ALTER TABLE client_users
            ADD CONSTRAINT client_users_tenant_user_fkey
            FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'client_groups_tenant_group_fkey' AND conrelid = 'client_groups'::regclass
    ) THEN
        ALTER TABLE client_groups
            ADD CONSTRAINT client_groups_tenant_group_fkey
            FOREIGN KEY (tenant_id, group_id) REFERENCES groups (tenant_id, id) ON DELETE CASCADE;
    END IF;
END $$;
