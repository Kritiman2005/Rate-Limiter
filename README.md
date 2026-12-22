# Rate Limiter with JWT cookie auth (Flask)

A login page limited to **5 attempts in any 60 seconds**, with access and refresh tokens
sent only as secure cookies, and a protected demo site behind it.

## Features

- Sliding-window rate limiter, written from scratch
- Login limited per client IP (IPv6 per /64) **and** per account
- Access token (JWT, 15 minutes) and refresh token (random, 7 days)
- Both tokens sent only as `HttpOnly; Secure; SameSite=Strict` cookies, never in a response body
- Refresh tokens stored hashed in SQLite, rotated on every use
- Login page with an attempts meter and lockout countdown
- Protected page at `/site` (a practice demo, not affiliated with HypeOn)

## Run

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    python run.py

Open http://localhost:5050 and sign in with `demo@example.com` / `Demo@12345`.

Chrome and Firefox accept Secure cookies on `http://localhost`. For Safari, use HTTPS:

    pip install cryptography && HTTPS=1 python run.py

## Deploying to Vercel (demo only)

`index.py` is the entry point. Set `SECRET_KEY` in the project's environment variables
(`python -c "import secrets; print(secrets.token_hex(32))"`), otherwise each instance signs
tokens with its own key.

Vercel runs the app in short-lived instances that share nothing. The SQLite database lives in
`/tmp` and the limiter in memory, so accounts and sessions can disappear at any time and the
5-per-60s limit is only enforced per instance. A real deployment needs a hosted database and
a shared store such as Redis.

## Settings (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `5050` | Server port (macOS AirPlay uses 5000) |
| `HTTPS` | off | `1` serves with a self-signed certificate |
| `SECRET_KEY` | generated into `instance/` | Signs access tokens |
| `ACCESS_TOKEN_TTL` | `900` | Access token lifetime in seconds |
| `REFRESH_TOKEN_TTL` | `604800` | Session lifetime in seconds |
| `SEED_DEMO_USER` | `1` | `0` skips creating the demo account |

The limit itself is `RATE_LIMIT_MAX` and `RATE_LIMIT_WINDOW` in `app/config.py`.

## Try it

- **Lockout:** enter a wrong password 5 times. The 6th attempt returns `429` and the page counts down.
- **Token refresh:** run `ACCESS_TOKEN_TTL=20 python run.py`, sign in, wait 20s, press **Check my session**.
- **Tests:** `python -m unittest -v`

## Structure

    run.py
    app/
      routes/        URL to controller mapping
      controllers/   request handling
      models/        SQLite queries (users, refresh tokens)
      middlewares/   rate limiter, auth guard, origin check
      utils/         token and cookie helpers
      templates/     login and demo site pages
      static/        CSS and JavaScript
    tests/

## API

POST bodies for register and login are JSON: `{"email": "...", "password": "..."}`.

| Method | Path | Notes |
|---|---|---|
| POST | `/api/auth/register` | 5 per 60s per IP; password 8 to 128 characters |
| POST | `/api/auth/login` | 5 per 60s per IP and per account |
| POST | `/api/auth/refresh` | rotates the refresh token |
| GET | `/api/auth/limits` | attempts left for your IP; does not count as an attempt |
| POST | `/api/auth/logout` | revokes the session and clears cookies |
| GET | `/api/auth/me` | needs a valid access token |
| GET | `/` | login page |
| GET | `/site` | protected page |

## How the limiter behaves

- Every login or register attempt counts, including successful and malformed ones.
- Rejected requests are not counted, so retrying does not extend the block.
- `X-Forwarded-For` is ignored, so clients cannot fake their address.
- Responses carry `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`;
  a `429` also carries `Retry-After`.

## Security notes

- Reusing an already used refresh token revokes the whole login session.
- A refresh does not extend the session beyond its original 7 days.
- POSTs from another origin are rejected.
- Logout revokes the refresh token; a copied access token stays valid until it expires.

## Known limitations

- Limiter counts are held in memory: they reset on restart and are not shared between
  processes. Use Redis for more than one.
- Behind a proxy, configure `ProxyFix`, or every user shares the proxy's IP.
- Anyone who knows an email can keep that account locked by failing on purpose.
- Slow guessing still allows 7,200 attempts a day per account. Add a daily cap or growing delays.
- Tabs take turns refreshing with the Web Locks API; a browser without it, or another API
  client, must not send two refreshes at once or the session is revoked.

## Before production

Use a real WSGI server with TLS, set your own `SECRET_KEY`, and start a fresh database with
`SEED_DEMO_USER=0`. The login page still shows the demo account hint, so remove it from
`app/templates/login.html`.
