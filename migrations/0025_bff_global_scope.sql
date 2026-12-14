-- Ensure an existing `rciam-admin-bff` client on the `dev` tenant includes `rciam:admin:global`
-- in `allowed_scopes` (bootstrap skips existing clients when overwrite = false).
UPDATE clients c
SET allowed_scopes = TRIM(BOTH ' ' FROM c.allowed_scopes || ' rciam:admin:global')
FROM tenants t
WHERE c.tenant_id = t.id
  AND t.slug = 'dev'
  AND c.id = 'rciam-admin-bff'
  AND position('rciam:admin:global' in c.allowed_scopes) = 0;
