# OIDC account provisioning

This branch extends the native authorization-code callback in NPMplus `2026-11-18-r1`.
The callback requires `OIDC_AUTO_PROVISION_GROUP` in the ID token's `groups` array.
It requests `openid email groups` and validates the ID-token signature with the
discovered issuer's JWKS, as well as the native state, nonce and PKCE checks.

An identity is the exact configured issuer and immutable `sub`. A new admitted
identity receives its own local administrator and native management permissions.
The first login needs a real email. An email that already belongs to an unlinked
local user is refused. Email never selects or moves an existing account.

Existing users must be linked explicitly before this callback is enabled. Their
names, email, password authentication, permissions and IDs are retained. Linked
users do not need to keep the same email claim. Disabled, deleted or demoted local
users remain denied. New accounts have no password authentication record.

The migration adds an identity table with unique issuer/subject and local-user
constraints, and one transaction lock row. Concurrent callbacks serialize account
creation without application retries. Account and permission creation commit in
the same transaction.

## Existing-account link

Stop the application and work from a backed-up database. Run the image's
`/app/scripts/link-oidc-account.js` with `plan INPUT OUTPUT`, inspect the private
plan, then use `apply PLAN RECEIPT`. Inputs and outputs need a `0700` directory
and `0600` regular files. The initial input contains:

```json
{"version":1,"issuer":"https://identity.example.test/application/o/proxy/","subject":"existing-immutable-subject","group":"proxy-administrators","user_id":1}
```

The tool fingerprints the complete existing user, native authentication and
permission records. Apply refuses drift, any pre-existing identity links, and
repeated attempts. It writes a private attempted marker before linking. It does
not generate credentials. Inspect a failed attempt; do not replay it.

## Build and verification

`Dockerfile.sso-provisioning` requires an explicit `BASE_IMAGE`. Use the reviewed,
pinned native base for a new installation. For an existing derived installation,
use its exact reviewed base so its migration history and dependencies remain.
The image replaces only the callback, account resolver, token integration,
identity migration and link command.

Run `backend/test/oidc-accounts.test.js` in an isolated image with empty `/data`
and the candidate backend mounted at `/candidate`. It exercises native
Knex/Objection/SQLite models, including four independent processes. Run
`backend/test/oidc-http.test.js` separately with empty `/data`; it uses strict
loopback HTTPS, a synthetic provider and the real callback/PKCE/JWKS path. Its
TLS fixture needs `/data/tls.{key,pem}` and `NODE_EXTRA_CA_CERTS=/data/tls.pem`.
No real IdP, production database or network is used by these fixtures.

Logout and session expiry keep the native NPMplus behavior. Group changes govern
new OIDC admission; they do not retrospectively revoke an already-issued native
session. Disable a local account or use the native session controls for immediate
local revocation. This branch does not add a password-login fallback.
