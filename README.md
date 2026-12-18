# Friends Messenger — admin-controlled prototype

**Not production-ready.** This is an unfinished text-messenger foundation. The admin can create user credentials; public registration is disabled on the API. Voice notes, file uploads, offline queues and several other originally requested features do not exist. No APK or EXE is included. No real deployment or PostgreSQL integration test has been performed. Passwords are hashed with bcrypt, but this code has not had a security review. The server can read messages; this is not end-to-end encrypted.

## How the new admin workflow works

- Open `/admin.html` on your deployed server. Sign in with the `ADMIN_USERNAME` and the password corresponding to `ADMIN_PASSWORD_HASH` configured on the server. No default admin password is embedded.
- Create a user's display name, unique custom number (`+` and 7–15 digits), unique lowercase username, and password (at least 12 characters, no more than 72 UTF-8 bytes). Record the password before submitting; the panel does not show it again. Share credentials privately with that friend.
- The friend opens `/` on the same HTTPS server and signs in with the username and password. Users cannot register themselves. The panel does not implement password reset, user removal, admin credential reset, or multi-admin management.
- Admin login token lives only in page memory and expires after 30 minutes. It is not persisted in browser storage. Users' app tokens use session storage. Both depend on safe HTTPS and an uncompromised browser.

## Hosting

Netlify Drag and Drop alone cannot run this long-lived Node server, PostgreSQL or its WebSocket gateway. The simplest path for this version is to host **the HTML and API together** on a Node host (for example Render or Railway) with PostgreSQL. The static HTML in `server/public/` is served by the Node process; no cross-origin configuration is required. Uploading `index.html` alone to Netlify will not provide the backend and will not make login work. A separate Netlify deployment needs explicit backend URL and restricted CORS configuration, neither of which has been set up here.

### Prepare

Install Node 20 and npm locally, then in the extracted repository run:

```bash
npm ci
npm test
```

Generate a bcrypt hash for a strong admin password. The prompt below displays what you type. Run it only on your own trusted computer, in private; do not commit the resulting hash or share it publicly:

```bash
node -e "const r=require('readline').createInterface({input:process.stdin,output:process.stdout});r.question('Admin password (input visible): ',async p=>{console.log(await require('bcryptjs').hash(p,12));r.close()})"
```

The password is **visible while typing** in this simple command; run privately. Store the hash as `ADMIN_PASSWORD_HASH` in the host's secret environment settings. Generate a `JWT_SECRET` with `openssl rand -hex 32`; keep it private and stable across restarts. Changing it logs all users out. Configure `ADMIN_USERNAME` separately.

Create a PostgreSQL database on your chosen provider and apply the schema once from a trusted machine with the PostgreSQL client:

```bash
psql "$DATABASE_URL" -f server/schema.sql
```

`DATABASE_URL` must refer to that provider's database; use its documented TLS requirements and private networking where available. For hosting, use the repo root, build command `npm ci`, start command `npm run start:server`. Set environment variables `DATABASE_URL`, `JWT_SECRET`, `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, and `TRUST_PROXY=1` only if there is exactly one trusted reverse proxy and the Node port is not directly reachable. The hosting provider normally supplies `PORT`. Configure the host's HTTPS domain and WebSocket support. Firewall the database and direct Node port.

Visit `https://YOUR-DOMAIN/admin.html` for the admin panel and `https://YOUR-DOMAIN/` for users. These are examples, not deployed links. Keep the admin URL private, use a unique strong password, backups, monitoring, and a security review before any actual use. There is no automated backup or production-hardened abuse protection. The in-memory rate limit resets on restart and is not shared between instances.

### Local checks and limitations

The available workspace ran three validation unit tests and `node --check server/src.js`. The account creation and access control flows were not integration tested: a PostgreSQL server, deployment account and HTTPS host were not available. This code must not be treated as a finished secure service. User sessions expire after seven days and cannot be revoked individually. Admin credentials cannot be rotated through the UI, and no multi-factor authentication is available. The WebSocket uses in-memory delivery and requires additional work for multi-instance deployment and reliable offline sync. Do not post real credentials or private messages into a test deployment.
