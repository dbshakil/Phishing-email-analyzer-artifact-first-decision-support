# Phishing Email Analyzer : artifact first decision support

A Python/Flask web application for analyzing emails to detect phishing attempts. It combines local heuristic analysis with external threat-intelligence services and gives analysts an artifact-first decision-support view rather than a single opinionated risk score.

---

## Features

### Local Analysis
- **Sender Analysis** – Spoofed domains, suspicious TLDs, free-email abuse
- **Subject Analysis** – Urgency keywords, threat language, phishing patterns
- **Body Analysis** – Suspicious keywords, PII requests, grammar issues
- **URL Analysis** – URL shorteners, IP-based links, suspicious subdomains, HTTP links
- **Attachment Analysis** – Dangerous file types, suspicious extensions, SHA-256 hashing

### Threat Intelligence Integrations
- **VirusTotal** – Domain reputation, URL scanning, and file-hash lookup for attachments
- **URLhaus (Abuse.ch)** – Real-time sender-domain blacklist check (no API key required)
- **Browserless** – Headless-browser screenshot and content preview of URLs found in the email

### AI-Assisted Analysis
- **Ollama** – Local LLM (default: `qwen2-vl:7b`) summarises findings in natural language

### Analyst Decision Support
- Decision-required mode: no automatic verdict — analyst reviews blocking indicators, rationale, and recommended actions
- Evidence snapshot groups all artifact results (VT, blacklist, screenshots) in one place
- Multilingual report export
- Analysis history / records tab

---

## Project Structure

```
.
├── web_app.py              # Flask routes and entry point
├── phish_analyzer.py       # Core analysis engine
├── external_services.py    # VT, URLhaus, Browserless, Ollama integrations
├── header_analyzer.py      # Raw email header parsing
├── config.py               # All configuration constants
├── cli.py                  # Command-line interface
├── batch_analyze.py        # Batch analysis of multiple emails
├── requirements.txt
├── .env.example            # Environment variable template
├── templates/              # Jinja2 HTML templates
├── static/                 # CSS / JS assets
├── records/                # Saved analysis records (auto-created)
├── sample-emails/          # .eml sample files for testing
└── test_files/             # Sample attachments for upload testing
```

---

## Installation

For full environment setup instructions, see [setup.md](setup.md).

### Quick setup (recommended)

```bash
git clone <repo-url>
cd phishing-email-analyzer-artifact-first-decision-support
chmod +x setup.sh
./setup.sh
```

### Manual setup

```bash
git clone <repo-url>
cd phishing-email-analyzer-artifact-first-decision-support
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

---

## Configuration

Copy `.env.example` to `.env` and fill in the values you need:

```bash
cp .env.example .env
```

| Variable | Default | Description |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | *(required for VT)* | VirusTotal v3 API key |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama API base URL |
| `OLLAMA_MODEL` | `qwen2-vl:7b` | Ollama model name |
| `OLLAMA_TIMEOUT` | `30` | Seconds before Ollama request times out |
| `BROWSERLESS_BASE_URL` | `http://localhost:3000` | Browserless instance URL |
| `BROWSERLESS_API_KEY` | *(optional)* | Browserless API key if required |
| `BROWSERLESS_TIMEOUT` | `15` | Seconds before screenshot request times out |
| `MAX_ATTACHMENT_SIZE_MB` | `50` | Maximum uploaded attachment size |
| `LOG_LEVEL` | `INFO` | Python logging level |

VirusTotal retry behaviour is tunable in `config.py`:
- `VIRUSTOTAL_MAX_RETRIES` (default 2)
- `VIRUSTOTAL_RETRY_BACKOFF` (default 0.75 s)
- `VIRUSTOTAL_RETRY_JITTER` (default 0.3)
- `VIRUSTOTAL_FAILURE_CACHE_TTL` (default 180 s)

---

## Running the Web App

```bash
source .venv/bin/activate
python web_app.py
```

Then open **http://127.0.0.1:8080** in your browser.

The web interface lets you:
- Paste sender, subject, and body text
- Upload attachment files (hashed and checked against VirusTotal)
- Provide raw email headers
- Toggle external services (Ollama, Browserless, VirusTotal, URLhaus)
- View an analyst decision-support page with per-artifact evidence
- Export a full text report

---

## Command-Line Interface

Analyze a single email from a JSON file:

```bash
python cli.py --file email.json
```

Interactive mode (enter fields manually):

```bash
python cli.py --interactive
```

Save report to file:

```bash
python cli.py --file email.json --output report.txt
```

JSON output:

```bash
python cli.py --file email.json --json-output
```

Batch analyze a folder of `.eml` files:

```bash
python batch_analyze.py --dir sample-emails/
```

---

## JSON Email Input Format

```json
{
  "sender": "support@example.com",
  "subject": "Urgent: Account Verification Required",
  "body": "Dear User, please verify your account immediately...",
  "headers": {
    "Received": "from mail.example.com ...",
    "X-Mailer": "PHPMailer"
  },
  "attachments": ["invoice.pdf"]
}
```

`headers` and `attachments` are optional.

---

## Python API

```python
from phish_analyzer import PhishingAnalyzer

analyzer = PhishingAnalyzer(use_external_services=True)

email = {
    'sender': 'unknown@suspicious.xyz',
    'subject': 'You have won a prize!',
    'body': 'Click here to claim your reward: http://bit.ly/abc123',
    'attachments': []
}

results = analyzer.analyze_email(email)
report  = analyzer.generate_report(results)
print(report)
```

---

## External Services Setup

### VirusTotal
1. Sign up at https://www.virustotal.com and get a free API key.
2. Set `VIRUSTOTAL_API_KEY` in your `.env` file.

### Ollama (local LLM)
1. Install Ollama from https://ollama.com.
2. Pull the model: `ollama pull qwen2-vl:7b`
3. Ollama runs on `http://localhost:11434` by default.

### Browserless (headless browser)
Run a local Browserless container:

```bash
docker run -p 3000:3000 ghcr.io/browserless/chromium
```

Or use a hosted Browserless instance and set `BROWSERLESS_BASE_URL` and `BROWSERLESS_API_KEY`.

### URLhaus
No setup required — the integration uses the public Abuse.ch URLhaus API.

---

## Dependencies

Key packages (see `requirements.txt` for the full list):

| Package | Purpose |
|---|---|
| Flask | Web framework |
| requests | HTTP client for external APIs |
| python-magic | File-type detection for attachments |
| beautifulsoup4 | HTML body parsing |
| python-dotenv | `.env` file loading |

---

## License

MIT
