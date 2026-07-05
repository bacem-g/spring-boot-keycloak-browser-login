# Current Time API

Spring Boot 4.1.0 and Java 25 REST API secured with Keycloak.

## Endpoints

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/auth/signup` | Public | Creates a user in Keycloak. |
| `POST` | `/api/auth/login` | Public | Returns a Keycloak token for username/password login. |
| `GET` | `/api/time/current` | Bearer token | Returns the current date and time. |

## Run Keycloak

```bash
docker compose up -d
```

Open `http://localhost:8081`, sign in with `admin` / `admin`, then create:

1. Realm: `current-time`
2. Client for API login:
   - Client ID: `current-time-api`
   - Client authentication: `On`
   - Standard flow: `On`
   - Direct access grants: `On`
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

## Run the API

```bash
export KEYCLOAK_CLIENT_SECRET=<current-time-api-secret>
export KEYCLOAK_ADMIN_CLIENT_SECRET=<current-time-admin-secret>
./mvnw spring-boot:run
```

## Try It

Signup:

```bash
curl -i -X POST http://localhost:8080/api/auth/signup \
  -H 'Content-Type: application/json' \
  -d '{"username":"user","password":"user", "firstName": "Dorra", "lastName": "Ghali", "email": "dorra.ghali@gmail.com"}'
```

Login:

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"user","password":"user"}' | jq -r .access_token)
```

Call the secured API:

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/time/current
```
