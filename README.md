# Simple Auth

A minimal Express-based authentication server using SQLite. For a compatible frontend, [see here](https://github.com/VitBenton88/login-ui).

## Features

- JWT authentication (hand-rolled, HS256)
- Short-lived access tokens + long-lived refresh tokens via httpOnly cookie
- Password hashing with scrypt (memory-hard, runs off the main thread) + random salt
- SQLite persistence via `better-sqlite3` (separate DBs for users and logs)
- Rate limiting: 10 failed logins, 30 refreshes and 20 registrations per 15 minutes per IP, plus a 300-request ceiling across all routes

## Getting Started

### Prerequisites

- [Node.js](https://nodejs.org/) v22+ (an even-numbered LTS line)

### Installation

```bash
git clone https://github.com/VitBenton88/simple-auth.git
cd simple-auth
npm install
```

### Environment Variables

| Variable | Description | Default |
|---|---|---|
| `JWT_SECRET` | Secret used to sign JWTs. **Required**, and must be at least 32 characters: the server refuses to start without it, or with a shorter one. | *(none — required)* |
| `ADMIN_EMAILS` | Comma-separated list of emails whose **existing** accounts are made admins (can list all users, read the audit logs, and edit/delete any account). Applied once at startup — see [Admins](#admins). | *(none — no admins)* |
| `CORS_ORIGIN` | Comma-separated list of origins allowed to make credentialed cross-origin requests (e.g. `http://localhost:5173,https://staging.example.com`). A single origin also works. If unset, cross-origin browser requests are blocked. | *(none — disabled)* |
| `COOKIE_SECURE` | Set to `false` to allow the refresh-token cookie over plain HTTP (local development only). Secure by default. | *(none — secure)* |
| `TRUST_PROXY` | Tells Express how many reverse-proxy hops (e.g. `1`) sit in front of it, or any other value its [`trust proxy` setting](https://expressjs.com/en/guide/behind-proxies.html) accepts. **Required if this service runs behind a proxy/load balancer** — without it, rate-limited routes (`/auth/login`, `/auth/refresh`, `/users/create`) will error on every request that carries an `X-Forwarded-For` header. | *(none — assumes no proxy)* |

Set `JWT_SECRET` to a long random string in production (e.g. `openssl rand -base64 48`).

**Deploying behind a proxy/load balancer?** Set `TRUST_PROXY` (see table above). This is easy to miss because the server starts up fine without it — the failure only shows up once real traffic arrives (any request carrying an `X-Forwarded-For` header, which is nearly all of them behind nginx/ALB/Cloudflare/etc.), at which point `/auth/login`, `/auth/refresh`, and `/users/create` will all return a generic `500` with no indication `TRUST_PROXY` is the cause. If you're deploying behind any reverse proxy or load balancer, set it before going live, not after debugging a broken login flow.

**Running the paired `login-ui` dev server locally over plain HTTP?** Set `COOKIE_SECURE=false`. The refresh-token cookie is secure by default (see table above), and browsers silently drop `Secure` cookies set over `http://` — refresh will look like it "just doesn't work," with no error in the response.

### Admins

Admin status is stored on each user row and synced from `ADMIN_EMAILS` **once, at startup**: accounts whose email is listed become admins, every other account is demoted. It is never derived from a request's email on the fly, because users can change their own email.

To make someone an admin:

1. Register the account normally.
2. Add its email to `ADMIN_EMAILS`.
3. Restart the server.

While an address is listed in `ADMIN_EMAILS`, nobody can register it through the API, and only an existing admin can change an account's email to it. That stops anyone from claiming an unregistered admin address and being promoted at the next restart. This is why the account has to exist before you list it.

### Running

```bash
JWT_SECRET="$(openssl rand -base64 48)" node app.js
```

Server starts on `http://localhost:3000`.

### Using the services directly

The `services/*.js` modules (`login`, `register`, `updateEmailById`, etc.) are plain exported functions with no framework dependency, so they're safe to import directly into another project instead of mounting the Express router. If you do, note that they assume their input has already been shape-validated — the checks in `validation.js` (`isValidEmail`, `isValidPassword`, `isValidId`) run once, in `routes/*.js`, not inside the services themselves. Calling a service function directly with malformed input (e.g. a non-string password) will throw rather than return a clean validation error; validate first, the same way the routes do.

---

## Auth Flow

1. **Register** — `POST /users/create`
2. **Login** — `POST /auth/login` returns an `accessToken` and sets a `refreshToken` httpOnly cookie
3. **Authenticated requests** — include the access token as `Authorization: Bearer <accessToken>`
4. **Refresh** — `POST /auth/refresh` uses the cookie to issue a new access token (15 min expiry) *and rotates the refresh token itself*, re-setting the cookie. The refresh token just used stops working immediately after — see note below.

---

## API Reference

### Auth

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/auth/login` | No | Login, returns access token (rate limited) |
| `POST` | `/auth/logout` | No | Clears the refresh token cookie and, if it is the current one, revokes every session for that user |
| `POST` | `/auth/refresh` | Cookie | Issues a new access token and rotates the refresh token (rate limited) |
| `GET` | `/auth/me` | Yes | Returns the authenticated user's profile |

**POST /auth/login**
```json
{ "email": "user@example.com", "password": "secret" }
```
Response: `{ "accessToken": "..." }`

**GET /auth/me**
Response: `{ "id": 1, "email": "user@example.com", "isAdmin": false, "created": "2024-01-15T10:22:05Z" }`

`isAdmin` reflects the account's stored admin flag, which is synced from `ADMIN_EMAILS` at startup (see [Admins](#admins)).

**Token versions and revocation:** every user has a token version, and both the access token and the refresh token carry the version they were issued under. Logout, every refresh, and an email or password change bump the version. That immediately retires every token issued before it, access tokens included.

**Refresh token rotation:** every successful `/auth/refresh` call issues a brand-new token pair (re-setting the cookie). The refresh token and access token that were just replaced stop working at once. This shrinks the window a stolen token stays useful for, but has consequences worth knowing before integrating:
- A client must persist the **new** `Set-Cookie` and the new `accessToken` from every refresh response.
- **Reuse detection:** presenting a refresh token that has already been rotated is treated as theft. It fails with `401` *and* revokes every token the user holds, which logs them out everywhere. A client that keeps a stale copy of the refresh token, or fires two refreshes at once, will log its own user out.
- Revocation is per-user, not per-session: refreshing on one device/tab invalidates the tokens on every *other* device/tab that same user is logged into. Logout, likewise, ends every session. A frontend integrating with this API should serialize/queue refresh calls (e.g. a single-flight mutex) rather than firing one per concurrent request.
- The refresh cookie is `HttpOnly`, `SameSite=Strict`, and scoped to `Path=/auth`.

---

### Users

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/users/create` | No | Register a new user (rate limited) |
| `GET` | `/users` | Admin | List all users |
| `GET` | `/users/:id` | Owner or Admin | Get a user by ID |
| `PUT` | `/users/update/:id` | Owner or Admin | Update a user's email |
| `DELETE` | `/users/delete/:id` | Owner or Admin | Delete a user's account (204 No Content on success) |

Users can update or delete their own account; admins can also act on any account. `GET /users` and `GET /logs` require the caller's email to be listed in `ADMIN_EMAILS`.

**POST /users/create**
```json
{ "email": "user@example.com", "password": "secret" }
```
Password must be 8-128 characters. Response: `{ "message": "...", "user": { "id": 1, "email": "...", "created": "..." } }`

**GET /users** and **GET /logs** accept `?limit=` (default 50, max 200) and `?offset=` (default 0) query params and return a paginated envelope:
```json
{
  "data": [...],
  "total": 42,
  "limit": 50,
  "offset": 0
}
```

**PUT /users/update/:id**
```json
{ "email": "new@example.com" }
```
Response: `{ "message": "...", "user": { "id": 1, "email": "...", "created": "..." } }`

---

### Logs

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/logs` | Admin | List all logs |
| `GET` | `/logs/:id` | Admin | Get a log entry by ID |
