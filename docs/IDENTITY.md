# Identity lifecycle

Ocelli supports local users, OIDC, SAML, TOTP MFA, SCIM provisioning, and OIDC
back-channel logout.

## OIDC

```json
"auth": {
  "oidc": {
    "enabled": true,
    "issuer": "https://keycloak.example/realms/ocelli",
    "client_id": "ocelli",
    "client_secret": "…",
    "redirect_uri": "https://ocelli.example/auth/oidc/callback",
    "scopes": "openid profile email",
    "username_claim": "preferred_username",
    "role_claim": "role",
    "role_map": {"ocelli-admin": "admin", "ocelli-analyst": "analyst"},
    "tenant_claim": "tenant",
    "admin_emails": ["soc-lead@example.com"],
    "disable_local": true,
    "password_login": true
  }
}
```

`password_login` is optional. When true, Ocelli accepts the username/password
on its own sign-in form and uses the provider's Direct Access Grant token
endpoint; Keycloak must allow Direct Access Grants for the client. The IdP
remains authoritative for credentials, roles, and tenants. When false, the
SIGN IN action uses the standard authorization-code redirect.

If a user exists in `users.json` (for example, provisioned by SCIM), its role,
tenant, and disabled state are authoritative at login. Deprovisioning therefore
takes effect even if the IdP still issues a token.

### In-console password changes

The account menu (**Change password**) and **Settings → Identity** can manage
Keycloak passwords when a dedicated service account is configured. Ocelli never
stores the master-realm admin password for this. Create a confidential client
with service accounts enabled (for example `ocelli-control`), grant its service
account the realm-management roles `view-users`, `query-users`, and
`manage-users`, then configure:

```json
"auth": {
  "oidc": {
    "admin": {
      "enabled": true,
      "client_id": "ocelli-control",
      "client_secret_file": "/etc/ocelli/keycloak-control-secret",
      "base_url": "http://127.0.0.1:18080/signin",
      "cafile": "/etc/ocelli/ca.crt"
    }
  }
}
```

`base_url` is optional; it is the internal Keycloak root used for Admin REST
writes. Use an internal loopback/private URL where a public reverse proxy only
forwards the login surface. The secret file must be mode `0600` and outside the
repository. With the admin block absent, the change-password action is hidden
and the endpoint returns `501`; login and ingest are unaffected.

## SCIM 2.0

```json
"auth": {
  "scim": {
    "enabled": true,
    "token_env": "OCELLI_SCIM_TOKEN",
    "default_role": "viewer",
    "default_tenant": "default",
    "group_roles": {
      "ocelli-admins": "admin",
      "ocelli-analysts": "analyst"
    }
  }
}
```

Endpoints (bearer token in `Authorization: Bearer …`):

- `GET/POST /scim/v2/Users`
- `GET/PUT/PATCH/DELETE /scim/v2/Users/{id}`
- `GET /scim/v2/ServiceProviderConfig`
- `GET /scim/v2/ResourceTypes`
- filter: `GET /scim/v2/Users?filter=userName eq "alice@example.com"`

SCIM-created users get an unusable random password hash; SSO is their login
path. `DELETE` deactivates the user and revokes active sessions.

Keycloak: create a realm, a confidential/public OIDC client, and a SCIM
bearer token. Use the same token in the Keycloak SCIM user federation/provider.

## Back-channel logout

The IdP posts a signed `logout_token` as
`application/x-www-form-urlencoded` to:

- `POST /auth/oidc/logout`
- `POST /auth/backchannel-logout` (alias)

Ocelli verifies the signature against JWKS, issuer, audience, `jti`, `iat`,
the back-channel `events` claim, rejects a `nonce`, and revokes sessions by
`sub` and/or `sid`. This endpoint is deliberately exempt from browser CSRF
checks because the IdP is cross-site; the signed token is the control.

## Keycloak local validation

`enterprise/docker-compose.yml` runs Keycloak on `127.0.0.1:18080`.
`enterprise/keycloak/validate_flow.py` provisions a disposable realm/client/
user, runs a real authorization-code browser flow against a test Ocelli
server, verifies the ID token through Keycloak JWKS, and tests back-channel
logout. It uses Docker and is not part of the default unit suite.

Validated 2026-12-03 against Keycloak 26.0 with Chromium:

- authorization-code + PKCE login reached `/events` with an analyst session;
- Keycloak JWKS signature and issuer/audience checks passed;
- Keycloak-initiated back-channel logout revoked the Ocelli session.

Run it with:

```bash
python enterprise/keycloak/validate_flow.py --browser --keep
```

## Keycloak administrator hardening

- MFA for Keycloak master/realm administrators is enforced in Keycloak, not in
  Ocelli. Require it for the bootstrap admin and any delegated realm admin;
  Ocelli cannot prove an IdP-side MFA ceremony from the OIDC claims it receives.
- Ocelli maps administrators through `auth.oidc.admin_emails` plus verified
  email. Deleting or disabling an SSO account refuses to remove the **last
  enabled Ocelli administrator** when no enabled local admin remains. The
  count is checked against Keycloak before the mutation.
- Keep the Ocelli Keycloak service account limited to `view-users`,
  `query-users`, and `manage-users`; it is not a realm administrator.
- The local breakglass admin is separate from the IdP path. Keep it enabled
  with MFA and an offline credential record.
