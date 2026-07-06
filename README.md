# Spring Boot Keycloak Browser Login

Spring Boot 4.1.0 and Java 25 example that uses Keycloak browser login with a server-side Spring Security session.

This project does not expose a username/password token login endpoint. The browser signs in through Keycloak, then calls the API with the Spring Boot session cookie.

## Endpoints

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/ui` | Public | Shows the browser UI. |
| `POST` | `/api/auth/signup` | Public | Creates a user in Keycloak. |
| `GET` | `/api/users/current` | Browser session | Returns the authenticated user's details, claims, authorities, and roles. |

## Run Keycloak

```bash
docker compose up -d
```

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

The browser login client is required even though no controller calls it directly. Spring Security reads it from
`spring.security.oauth2.client.registration.keycloak.*` in `src/main/resources/application.properties`, using
`KEYCLOAK_CLIENT_ID` and `KEYCLOAK_CLIENT_SECRET`.
When the browser opens `/oauth2/authorization/keycloak`, Spring Security uses that client registration to build the
authorization request, validate the callback at `/login/oauth2/code/keycloak`, and exchange the authorization code for
tokens.

## LDAP User Federation

In the `current-time` realm, open **User federation**, add an **LDAP** provider, and use this public test LDAP server:

| Setting | Value |
| --- | --- |
| Vendor | `Other` |
| Connection URL | `ldap://ldap.forumsys.com:389` |
| Bind type / Authentication type | `simple` |
| Bind DN | `cn=read-only-admin,dc=example,dc=com` |
| Bind credential | `password` |
| Users DN | `dc=example,dc=com` |
| Username LDAP attribute | `uid` |
| RDN LDAP attribute | `uid` |
| UUID LDAP attribute | `entryUUID` |
| User Object Classes | `inetOrgPerson, organizationalPerson` |
| Search Scope | `Subtree` |
| Import Users | `ON` |
| Edit Mode | `READ_ONLY` |

Example test users:

| Username | Password |
| --- | --- |
| `einstein` | `password` |
| `newton` | `password` |
| `tesla` | `password` |
| `gauss` | `password` |
| `euler` | `password` |
| `riemann` | `password` |
| `euclid` | `password` |

## Run the App

```bash
export KEYCLOAK_CLIENT_SECRET=<current-time-api-secret>
export KEYCLOAK_ADMIN_CLIENT_SECRET=<current-time-admin-secret>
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
