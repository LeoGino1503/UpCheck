# UpCheck

Giám sát **UP/DOWN** cho **domain bất kỳ**, dashboard theo site, **mô phỏng kiểm tra an ninh** (36 modules).

**Stack:** Hono API · PostgreSQL · Redis · **React (Vite)** Web UI · Docker

## Quick start

```bash
cp .env.example .env
docker compose up -d

npm install
cd web && npm install && cd ..
npm run db:push

# Terminal 1 — API
npm run dev

# Terminal 2 — React Web UI
npm run dev:web
```

| Service | URL |
|---------|-----|
| **Web UI (React)** | http://localhost:5173 |
| API | http://localhost:3000 |

Hoặc một lệnh (cần `concurrently`):

```bash
npm run dev:all
```

Production (API phục vụ UI đã build):

```bash
npm run build
npm start
# → http://localhost:3000
```

## Docker services

| Service  | Port | Credentials |
|----------|------|-------------|
| Postgres | 5432 | `upcheck` / `upcheck_secret` / DB `upcheck` |
| Redis    | 6379 | no password |

## API flow

### 1. Đăng nhập

**Web UI:** `/login` — email + mật khẩu hoặc Google.

**API (curl):** đăng ký / đăng nhập → nhận `token` (session `upt_...`, 7 ngày):

```bash
curl -X POST http://localhost:3000/api/v1/auth/signup \
  -H "Content-Type: application/json" \
  -d '{"email":"you@example.com","password":"your-password"}'

curl -X POST http://localhost:3000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"you@example.com","password":"your-password"}'
```

Dùng header `Authorization: Bearer <token>` cho các request sau.

**Google (Web UI):** Cấu hình trong `.env`:

```env
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
API_URL=http://localhost:3000
WEB_ORIGIN=http://localhost:5173
```

Tạo OAuth Client tại [Google Cloud Console](https://console.cloud.google.com/apis/credentials) — **Authorized redirect URI:**

`http://localhost:3000/api/v1/auth/google/callback`

### 2. Tạo site (domain bất kỳ)

```bash
curl -X POST http://localhost:3000/api/v1/sites \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","name":"My Site"}'
```

### 3. Check UP/DOWN & biểu đồ latency

Ping tự động mỗi **15 phút** (`PING_INTERVAL_MINUTES`). UI: biểu đồ latency + `GET /api/v1/sites/:id/latency?hours=24`.

```bash
curl -X POST http://localhost:3000/api/v1/sites/SITE_ID/ping \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### 4. Dashboard

```bash
curl http://localhost:3000/api/v1/sites/SITE_ID/dashboard \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### 5. Mô phỏng kiểm tra an ninh

```bash
curl -X POST http://localhost:3000/api/v1/sites/SITE_ID/security/scan \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"preset":"threats"}'
```

**36 modules** — `GET /api/v1/security/catalog`:

| Nhóm | Vectơ / Modules |
|------|-----------------|
| HTTP & Headers | security_headers, hsts, cookie, cors, … |
| Injection & SSRF | sqli_probe, nosql_probe, **ssrf_probe** |
| XSS & CSRF | **xss_reflected**, csrf |
| API & DDoS | api_discovery, rate_limit, **ddos_resilience** |
| Cloud | **k8s_misconfig** |
| **Threat Intelligence** | **phishing_social**, **oauth_mfa_surface**, **credential_stuffing**, **supply_chain_risk**, **ransomware_indicators**, **rce_probe**, **prompt_injection_ai**, **data_poisoning_ai**, **api_key_leakage**, **privilege_escalation**, **zero_day_posture** |

**Presets:** `quick` (7) · `standard` (16) · `threats` (17) · `full` (36)

Poll: `GET /api/v1/security/scans/:scanId`

### 6. Ping scheduler

API tự ping mọi monitor mỗi 15 phút. Cron HTTP (tùy chọn):

```bash
curl -H "Authorization: Bearer CRON_SECRET" \
  http://localhost:3000/api/v1/cron/ping
```

## Endpoints

| Method | Path | Auth |
|--------|------|------|
| GET | `/health` | — |
| POST | `/api/v1/auth/signup` | — |
| POST | `/api/v1/auth/login` | — |
| GET | `/api/v1/auth/google` | — |
| GET | `/api/v1/auth/me` | Bearer |
| GET | `/api/v1/sites/overview` | Bearer |
| POST/GET/DELETE | `/api/v1/sites` | Bearer |
| GET | `/api/v1/sites/:id/latency` | Bearer |
| POST | `/api/v1/sites/:id/security/scan` | Bearer |
| GET | `/api/v1/security/catalog` | — |
| GET | `/api/v1/cron/ping` | CRON_SECRET |

## Env

```env
PING_INTERVAL_MINUTES=15
SCAN_MAX_REQUESTS=30
SCAN_DDOS_BURST=25
```

## Lưu ý pháp lý

Chỉ quét domain **do chính user sở hữu/được phép**. Module **Threat Intelligence** là mô phỏng surface/rủi ro — không thực hiện phishing email, DDoS thật, ransomware, hay khai thác zero-day.

## Web UI

- Đăng nhập email/Google
- Sites overview + scheduler status
- Dashboard: latency chart, security scan (preset **Threats**), severity đầy đủ

## Cấu trúc

```
src/           # Hono API
web/src/       # React UI
docker-compose.yml
```
