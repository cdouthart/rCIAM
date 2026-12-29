#!/bin/sh
set -eu

LLDAP_URL="${LLDAP_URL:-http://lldap:17170}"
LLDAP_ADMIN_USER="${LLDAP_ADMIN_USER:-admin}"
LLDAP_ADMIN_PASS="${LLDAP_ADMIN_PASS:-adminpass}"

TOKEN=$(curl -sf -X POST "${LLDAP_URL}/auth/simple/login" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"${LLDAP_ADMIN_USER}\",\"password\":\"${LLDAP_ADMIN_PASS}\"}" \
  | jq -r '.token')

gql() {
  curl -sf -X POST "${LLDAP_URL}/api/graphql" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H 'Content-Type: application/json' \
    -d "$1" >/dev/null
}

# Create groups idempotently
gql '{"query":"mutation { createGroup(name: \"engineering\") { id } }"}' || true
gql '{"query":"mutation { createGroup(name: \"ldap-admins\") { id } }"}' || true

GROUPS_JSON=$(curl -sf -X POST "${LLDAP_URL}/api/graphql" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H 'Content-Type: application/json' \
  -d '{"query":"{ groups { id displayName } }"}')

ENG_ID=$(echo "$GROUPS_JSON" | jq -r '.data.groups[] | select(.displayName=="engineering") | .id')
ADMIN_GRP_ID=$(echo "$GROUPS_JSON" | jq -r '.data.groups[] | select(.displayName=="ldap-admins") | .id')

# Create users idempotently
gql '{"query":"mutation { createUser(user: { id: \"jdoe\", email: \"jdoe@rciam.local\", displayName: \"Jane Doe\", firstName: \"Jane\", lastName: \"Doe\" }) { id } }"}' || true
gql '{"query":"mutation { createUser(user: { id: \"asmith\", email: \"asmith@rciam.local\", displayName: \"Alex Smith\", firstName: \"Alex\", lastName: \"Smith\" }) { id } }"}' || true

# Assign group memberships
if [ -n "${ENG_ID}" ]; then
  gql "{\"query\":\"mutation { addUserToGroup(userId: \\\"jdoe\\\", groupId: ${ENG_ID}) { ok } }\"}" || true
  gql "{\"query\":\"mutation { addUserToGroup(userId: \\\"asmith\\\", groupId: ${ENG_ID}) { ok } }\"}" || true
fi
if [ -n "${ADMIN_GRP_ID}" ]; then
  gql "{\"query\":\"mutation { addUserToGroup(userId: \\\"jdoe\\\", groupId: ${ADMIN_GRP_ID}) { ok } }\"}" || true
fi

echo "LLDAP seed complete."
