# Spring Boot Keycloak Browser Login

Spring Boot 4.1.0 and Java 25 example that uses Keycloak browser login with a server-side Spring Security session.

This project does not expose a username/password token login endpoint. The browser signs in through Keycloak, then calls the API with the Spring Boot session cookie.

## Endpoints

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/ui` | Public | Shows the browser UI. |
| `POST` | `/api/auth/signup` | Public | Creates a user in Keycloak. |
| `GET` | `/api/users/current` | Browser session | Returns the authenticated user's details, claims, authorities, and roles. |

## Run Keycloak And LDAP

```bash
docker compose up -d
```

The Docker Compose setup stores Keycloak data in a named Docker volume called `keycloak_data`, so realms, clients, users, and role mappings survive container restarts and recreations.

This starts:

| Service | URL / port | Credentials |
| --- | --- | --- |
| Keycloak | `http://localhost:8081` | `admin` / `admin` |
| LDAP | `ldap://localhost:389` from your host, `ldap://ldap:389` from Keycloak | bind as `cn=admin,dc=current-time,dc=local` / `admin` |

Open `http://localhost:8081`, sign in with `admin` / `admin`, then create:

1. Realm: `current-time`
2. Client for browser login:
   - Client ID: `current-time-api`
   - Client authentication: `On`
   - Standard flow: `On`
   - Direct access grants: `Off`
   - Valid redirect URIs: `http://localhost:8080/login/oauth2/code/keycloak`
   - Valid post logout redirect URIs: `http://localhost:8080/ui`
   - Web origins: `http://localhost:8080`
   - Copy its client secret into `KEYCLOAK_CLIENT_SECRET`
3. Client for signup administration, needed only if you use `/api/auth/signup` to create Keycloak users:
   - Client ID: `current-time-admin`
   - Client authentication: `On`
   - Service accounts: `On`
   - Copy its client secret into `KEYCLOAK_ADMIN_CLIENT_SECRET`
   - In service account roles, assign realm-management role `manage-users`

For production, do not rely on Keycloak's local dev storage. Run Keycloak with a real external database such as PostgreSQL. A Docker volume is fine for local development and tutorials, but production Keycloak should use a managed/persistent database with backups, migrations, monitoring, and a clear recovery plan.

The browser login client is required even though no controller calls it directly. Spring Security reads it from
`spring.security.oauth2.client.registration.keycloak.*` in `src/main/resources/application.properties`, using
`KEYCLOAK_CLIENT_ID` and `KEYCLOAK_CLIENT_SECRET`.
When the browser opens `/oauth2/authorization/keycloak`, Spring Security uses that client registration to build the
authorization request, validate the callback at `/login/oauth2/code/keycloak`, and exchange the authorization code for
tokens.

## LDAP User Federation

In the `current-time` realm, open **User federation**, add an **LDAP** provider, and use the local Docker LDAP server.

Use `ldap://ldap:389` because Keycloak runs inside Docker Compose and reaches LDAP by service name.

| Setting | Value |
| --- | --- |
| Vendor | `Other` |
| Connection URL | `ldap://ldap:389` |
| Bind type / Authentication type | `simple` |
| Bind DN | `cn=admin,dc=current-time,dc=local` |
| Bind credential | `admin` |
| Users DN | `ou=people,dc=current-time,dc=local` |
| Username LDAP attribute | `uid` |
| RDN LDAP attribute | `uid` |
| UUID LDAP attribute | `entryUUID` |
| User Object Classes | `inetOrgPerson, organizationalPerson, person` |
| Search Scope | `Subtree` |
| Import Users | `ON` |
| Edit Mode | `READ_ONLY` |

After saving the provider, use **Action** -> **Sync all users**. Then search for one of these users in Keycloak:

| Username | Password |
| --- | --- |
| `einstein` | `password` |
| `newton` | `password` |
| `tesla` | `password` |

The LDAP seed also creates these groups:

| Group | Members |
| --- | --- |
| `scientists` | `einstein`, `newton`, `tesla` |
| `admins` | `einstein` |

To import LDAP groups too, add an LDAP mapper under the same provider:

| Mapper Setting | Value |
| --- | --- |
| Mapper type | `group-ldap-mapper` |
| LDAP Groups DN | `ou=groups,dc=current-time,dc=local` |
| Group Name LDAP Attribute | `cn` |
| Group Object Classes | `groupOfNames` |
| Membership LDAP Attribute | `member` |
| Membership Attribute Type | `DN` |
| User Roles Retrieve Strategy | `LOAD_GROUPS_BY_MEMBER_ATTRIBUTE` |
| Mode | `READ_ONLY` |

## Run the App

```bash
export KEYCLOAK_CLIENT_SECRET=<current-time-api-secret>
export KEYCLOAK_ADMIN_CLIENT_SECRET=<current-time-admin-secret>
./scripts/dev.sh
```

The app includes Spring Boot DevTools for local development:

- Java changes are compiled by `scripts/dev.sh`; DevTools then restarts the backend automatically.
- Static UI changes under `src/main/resources/static` are served directly and copied by `scripts/dev.sh`.
- DevTools starts a LiveReload server; install/enable a LiveReload browser extension if you want the browser tab to refresh automatically after UI changes.

You can still run the app without the watcher:

```bash
./mvnw spring-boot:run
```

Open:

```text
http://localhost:8080/ui
```

## Login Flow

1. The Login button opens `/oauth2/authorization/keycloak` on the Spring Boot app.
2. Spring Security redirects the browser to Keycloak on `http://localhost:8081`.
3. Keycloak authenticates the user and redirects back to `/login/oauth2/code/keycloak`.
4. Spring Security exchanges the authorization code for tokens server-side.
5. Spring Security stores the authenticated user in the server session.
6. Later browser API calls use the `JSESSIONID` cookie, not an `Authorization: Bearer` header.
