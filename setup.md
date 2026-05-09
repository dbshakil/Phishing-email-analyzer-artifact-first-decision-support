# Setup Guide

This document explains how to set up and run Phishing Email Analyzer : artifact first decision support locally.

## 1) Prerequisites

- Python 3.10+
- pip
- Git
- (Optional) Docker, if you want to run Browserless locally
- (Optional) Ollama, if you want LLM-assisted analysis

## 2) Clone the repository

```bash
git clone <repo-url>
cd phishing-email-analyzer-artifact-first-decision-support
```

## 3) Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

## 4) Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

## 5) Configure environment variables

Create your environment file:

```bash
cp .env.example .env
```

Open `.env` and configure values as needed:

- `VIRUSTOTAL_API_KEY` (required for VirusTotal checks)
- `OLLAMA_BASE_URL` and `OLLAMA_MODEL` (optional)
- `BROWSERLESS_BASE_URL` and `BROWSERLESS_API_KEY` (optional)

## 6) Run the web application

```bash
python web_app.py
```

Open in browser:

```text
http://127.0.0.1:8080
```

## 7) Optional service setup

### VirusTotal

1. Create an account at https://www.virustotal.com
2. Add your API key to `.env` as `VIRUSTOTAL_API_KEY`

### Ollama

1. Install Ollama from https://ollama.com
2. Pull model:

```bash
ollama pull qwen2-vl:7b
```

### Browserless (local Docker)

```bash
docker run -p 3000:3000 ghcr.io/browserless/chromium
```

Then set in `.env`:

- `BROWSERLESS_BASE_URL=http://localhost:3000`

## 8) Verify setup

Run a quick command-line analysis:

```bash
python cli.py --interactive
```

If the command runs and the web app loads, setup is complete.
