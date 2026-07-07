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

The Docker Compose setup stores Keycloak data in a named Docker volume called `keycloak_data`, so realms, clients, users, and role mappings survive container restarts and recreations.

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
3. Client for signup administration:
   - Client ID: `current-time-admin`
   - Client authentication: `On`
   - Service accounts: `On`
   - Copy its client secret into `KEYCLOAK_ADMIN_CLIENT_SECRET`
   - In service account roles, assign realm-management role `manage-users`

For production, do not rely on Keycloak's local dev storage. Run Keycloak with a real external database such as PostgreSQL. A Docker volume is fine for local development and tutorials, but production Keycloak should use a managed/persistent database with backups, migrations, monitoring, and a clear recovery plan.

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
