ALTER TABLE identity_providers
    ADD COLUMN provisioning_mode TEXT NOT NULL DEFAULT 'transient'
        CHECK (provisioning_mode IN ('transient', 'jit_linked')),
    ADD COLUMN email_linking_policy TEXT NOT NULL DEFAULT 'require_confirmation'
        CHECK (email_linking_policy IN ('require_confirmation', 'auto_link_verified_email', 'reject_conflict'));

CREATE TABLE user_federated_identities (
    id               UUID PRIMARY KEY,
    tenant_id        UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id          UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    idp_id           UUID NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    external_subject TEXT NOT NULL,
    email            TEXT,
    email_verified   BOOLEAN NOT NULL DEFAULT FALSE,
    linked_at        TIMESTAMPTZ NOT NULL,
    last_login_at    TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, idp_id, external_subject)
);
CREATE INDEX idx_user_federated_identities_user
    ON user_federated_identities (tenant_id, user_id);
CREATE INDEX idx_user_federated_identities_idp
    ON user_federated_identities (idp_id);

-- Mirror user_groups.source_store_id provenance for upstream IdPs:
--   source_idp_id IS NULL     => manual or user-store membership (preserved on IdP sync)
--   source_idp_id IS NOT NULL => synced/managed by that identity provider
ALTER TABLE user_groups
    ADD COLUMN source_idp_id UUID REFERENCES identity_providers (id) ON DELETE CASCADE;
CREATE INDEX idx_user_groups_idp
    ON user_groups (tenant_id, user_id, source_idp_id)
    WHERE source_idp_id IS NOT NULL;
CREATE INDEX idx_user_groups_source_idp_fk
    ON user_groups (source_idp_id)
    WHERE source_idp_id IS NOT NULL;

ALTER TABLE user_roles
    ADD COLUMN source_idp_id UUID REFERENCES identity_providers (id) ON DELETE CASCADE;
CREATE INDEX idx_user_roles_idp
    ON user_roles (tenant_id, user_id, source_idp_id)
    WHERE source_idp_id IS NOT NULL;
CREATE INDEX idx_user_roles_source_idp_fk
    ON user_roles (source_idp_id)
    WHERE source_idp_id IS NOT NULL;

-- Support self-service IdP linking from /account/security through standard OIDC/SAML callbacks.
ALTER TABLE federation_auth_states
    ADD COLUMN link_user_id UUID REFERENCES users (id) ON DELETE CASCADE;
CREATE INDEX idx_federation_auth_states_link_user
    ON federation_auth_states (link_user_id)
    WHERE link_user_id IS NOT NULL;
