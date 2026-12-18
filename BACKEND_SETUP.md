# ThreatLens Backend Configuration

ThreatLens uses a Node.js + Express backend (`server.ts`) to keep all external API credentials strictly on the server and proxy requests to VirusTotal API v3 and Google Gemini.

## Environment Variables

Set these variables in your server environment, Vercel **Project Settings > Environment Variables**, or AI Studio **Settings > Secrets** panel:

```env
VIRUSTOTAL_API_KEY=your_api_key_here
GEMINI_API_KEY=your_gemini_api_key_here
```

Optional server settings:
- `PORT` (defaults to `3000`)
- `VT_POLL_TIMEOUT_MS` (defaults to `25000` ms for polling `/api/v3/analyses/{id}`)
- `VT_POLL_INTERVAL_MS` (defaults to `2500` ms)

## Security Boundaries

- `VIRUSTOTAL_API_KEY` and `GEMINI_API_KEY` are read exclusively via `process.env` inside `server.ts`.
- Neither key is ever prefixed with `VITE_`, logged to stdout/stderr, or returned in HTTP responses.
- File uploads are capped at `32 MB` via `multer` memory storage (`POST /api/virustotal/files/upload`), matching VirusTotal's standard `/api/v3/files` upload limit.
- If `VIRUSTOTAL_API_KEY` is missing, `/api/health/integrations` reports `virustotalConfigured: false` and scan endpoints return HTTP `503` so the UI displays a clear configuration warning instead of simulated results.

## Backend API Endpoints

- `GET /api/health/integrations` — Safe boolean readiness flags (`virustotalConfigured`, `geminiConfigured`)
- `POST /api/virustotal/urls/lookup` — Checks existing report via `GET /api/v3/urls/{url_id}`
- `POST /api/virustotal/urls/scan` — Submits URL via `POST /api/v3/urls` and polls `GET /api/v3/analyses/{id}`
- `GET /api/virustotal/analyses/:id` — Checks pending VirusTotal analysis status
- `GET /api/virustotal/files/:sha256` — Checks existing file report via `GET /api/v3/files/{sha256}`
- `POST /api/virustotal/files/upload` — Uploads consented file (`<= 32 MB`) via `POST /api/v3/files` and polls analysis
- `GET /api/virustotal/domains/:domain` — Fetches domain report via `GET /api/v3/domains/{domain}`
- `GET /api/virustotal/ip/:ip` — Fetches IPv4/IPv6 report via `GET /api/v3/ip_addresses/{ip}`
- `POST /api/ai/explain` — Uses Gemini (`gemini-4-hydrogen`) to explain real VirusTotal scan results in plain language
- `POST /api/ai/analyze-message` — Uses Gemini (`gemini-4-hydrogen`) to analyze suspicious SMS/email/chat messages
- `POST /api/ai/assistant` — Powers the ThreatLens AI Security Assistant
