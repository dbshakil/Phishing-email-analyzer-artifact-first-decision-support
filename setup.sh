#!/usr/bin/env bash
set -euo pipefail

# Bootstrap script for local development setup.
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required but was not found."
  exit 1
fi

PYTHON_VERSION="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "Using Python ${PYTHON_VERSION}"

if [[ ! -d ".venv" ]]; then
  echo "Creating virtual environment in .venv..."
  python3 -m venv .venv
else
  echo "Virtual environment already exists at .venv"
fi

# shellcheck disable=SC1091
source .venv/bin/activate

echo "Upgrading pip..."
python -m pip install --upgrade pip

echo "Installing project dependencies..."
pip install -r requirements.txt

if [[ ! -f ".env" ]]; then
  if [[ -f ".env.example" ]]; then
    cp .env.example .env
    echo "Created .env from .env.example"
  else
    echo "Warning: .env.example not found, skipping .env creation"
  fi
else
  echo ".env already exists, leaving it unchanged"
fi

cat <<'DONE'

Setup complete.

Next steps:
1. Update .env with your service keys (for example VIRUSTOTAL_API_KEY).
2. Start the app:
   source .venv/bin/activate
   python web_app.py
3. Open http://127.0.0.1:8080
DONE
