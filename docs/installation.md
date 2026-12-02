# Installation & Setup Guide

## Prerequisites

- Windows 11 (64-bit)
- Python 3.11+ (`py -3.11`)
- Node.js 20+ and npm 10+
- Git

## 1. Backend Setup

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
Copy-Item .env.example .env
```

> [!NOTE]
> Default backend port is `8001` (`THREATHUNT_PORT=8001`) because port `8000` is commonly bound by local `splunkd` installations. Adjust `.env` if needed.

Start the FastAPI backend:

```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

API documentation is available at `http://127.0.0.1:8001/docs`.

## 2. Frontend Setup

```powershell
cd frontend
npm install
npm run dev
```

Open the SOC Dashboard at `http://localhost:5173`. Vite proxies `/api/*` requests to `http://127.0.0.1:8001`.

## 3. Running Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```
