"""
Configuration for external services
"""

import os
from dotenv import load_dotenv

load_dotenv()

# Ollama Configuration
OLLAMA_BASE_URL = os.getenv('OLLAMA_BASE_URL', 'http://localhost:11434')
OLLAMA_MODEL = os.getenv('OLLAMA_MODEL', 'qwen3-vl:4b')
OLLAMA_SUMMARY_MODEL = os.getenv('OLLAMA_SUMMARY_MODEL', 'llama3.1:8b')

# Browserless.io Configuration
BROWSERLESS_BASE_URL = os.getenv('BROWSERLESS_BASE_URL', 'http://localhost:3000')
BROWSERLESS_API_KEY = os.getenv('BROWSERLESS_API_KEY', '')

# VirusTotal Configuration
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')
VIRUSTOTAL_BASE_URL = os.getenv('VIRUSTOTAL_BASE_URL', 'https://www.virustotal.com/api/v3')
VIRUSTOTAL_TIMEOUT = int(os.getenv('VIRUSTOTAL_TIMEOUT', 15))
VIRUSTOTAL_MAX_RETRIES = int(os.getenv('VIRUSTOTAL_MAX_RETRIES', 2))
VIRUSTOTAL_RETRY_BACKOFF = float(os.getenv('VIRUSTOTAL_RETRY_BACKOFF', 0.75))
VIRUSTOTAL_RETRY_JITTER = float(os.getenv('VIRUSTOTAL_RETRY_JITTER', 0.3))
VIRUSTOTAL_FAILURE_CACHE_TTL = int(os.getenv('VIRUSTOTAL_FAILURE_CACHE_TTL', 180))

# Sender domain blacklist feed configuration (abuse.ch URLhaus host lookup)
DOMAIN_BLACKLIST_BASE_URL = os.getenv('DOMAIN_BLACKLIST_BASE_URL', 'https://urlhaus-api.abuse.ch/v1/host/')
DOMAIN_BLACKLIST_TIMEOUT = int(os.getenv('DOMAIN_BLACKLIST_TIMEOUT', 10))

# Safety Configuration
MAX_ATTACHMENT_SIZE_MB = int(os.getenv('MAX_ATTACHMENT_SIZE_MB', 50))
OLLAMA_TIMEOUT = int(os.getenv('OLLAMA_TIMEOUT', 30))
BROWSERLESS_TIMEOUT = int(os.getenv('BROWSERLESS_TIMEOUT', 15))

# Learning Configuration
LEARNING_ENABLED = os.getenv('LEARNING_ENABLED', 'true').lower() == 'true'
LEARNING_SAMPLES_DIR = os.getenv('LEARNING_SAMPLES_DIR', 'sample-emails')
LEARNING_CACHE_FILE = os.getenv('LEARNING_CACHE_FILE', '.learned_indicators.json')
LEARNING_MAX_FILES = int(os.getenv('LEARNING_MAX_FILES', 1200))

# Dangerous file extensions
DANGEROUS_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.scr', '.pif', '.vbs', '.js', '.jar',
    '.com', '.msi', '.ps1', '.psm1', '.psd1', '.reg', '.asm', '.cpp'
}

# Macro-enabled document extensions
MACRO_EXTENSIONS = {
    '.docm', '.xlsm', '.pptm', '.xlam', '.ppam', '.ppsm'
}

# Safe extensions for content analysis
SAFE_FOR_ANALYSIS = {
    '.pdf', '.txt', '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.tiff',
    '.doc', '.xls', '.ppt', '.odt', '.ods', '.odp'
}
