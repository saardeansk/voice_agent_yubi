# VoiceGuard AI Frontend

React + Vite + TypeScript security analytics console for auditing autonomous voice agent transcripts, inspecting redacted findings, monitoring persistent async audit jobs, and running invariant verification sweeps.

## Prerequisites

- Node.js 20+ (verified with v26.14.0)
- Running VoiceGuard AI FastAPI backend (`http://127.0.0.1:8000`)

## Setup

```powershell
cd frontend
Copy-Item .env.example .env
npm.cmd install
```

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `VITE_API_BASE_URL` | `http://127.0.0.1:8000` | Base URL of the VoiceGuard AI FastAPI service |

## Run Development Server

```powershell
npm.cmd run dev
```

Open `http://127.0.0.1:5173`.

## Production Build

```powershell
npm.cmd run build
```

Outputs static assets to `frontend/dist/`.
