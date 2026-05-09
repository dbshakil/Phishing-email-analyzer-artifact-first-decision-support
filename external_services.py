"""
Integration with external services: Ollama, Browserless.io
"""

import requests
import base64
import logging
import hashlib
import urllib.parse
import time
import random
from typing import Dict, Optional, List, Tuple
from pathlib import Path
import json
import tempfile

from config import (
    OLLAMA_BASE_URL, OLLAMA_MODEL, OLLAMA_SUMMARY_MODEL, OLLAMA_TIMEOUT,
    BROWSERLESS_BASE_URL, BROWSERLESS_API_KEY, BROWSERLESS_TIMEOUT,
    VIRUSTOTAL_API_KEY, VIRUSTOTAL_BASE_URL, VIRUSTOTAL_TIMEOUT,
    VIRUSTOTAL_MAX_RETRIES, VIRUSTOTAL_RETRY_BACKOFF,
    VIRUSTOTAL_RETRY_JITTER, VIRUSTOTAL_FAILURE_CACHE_TTL,
    DOMAIN_BLACKLIST_BASE_URL, DOMAIN_BLACKLIST_TIMEOUT,
    DANGEROUS_EXTENSIONS, MACRO_EXTENSIONS, SAFE_FOR_ANALYSIS
)

logger = logging.getLogger(__name__)


class OllamaAnalyzer:
    """Analyze attachments using Ollama with vision models"""
    
    def __init__(self):
        self.base_url = OLLAMA_BASE_URL
        self.model = OLLAMA_MODEL
        self.summary_model = OLLAMA_SUMMARY_MODEL
        self.timeout = OLLAMA_TIMEOUT
    
    def is_available(self) -> bool:
        """Check if Ollama service is available"""
        try:
            response = requests.get(
                f"{self.base_url}/api/tags",
                timeout=5
            )
            return response.status_code == 200
        except Exception as e:
            logger.warning(f"Ollama service not available: {e}")
            return False
    
    def analyze_attachment(self, file_path: str, file_name: str) -> Dict:
        """
        Analyze attachment content using Ollama vision model
        
        Args:
            file_path: Path to the attachment file
            file_name: Name of the attachment file
        
        Returns:
            Analysis results with malware risk assessment
        """
        analysis = {
            'file_name': file_name,
            'analysis': None,
            'risk_indicators': [],
            'error': None,
            'model_used': self.model
        }
        
        try:
            # Check file extension
            file_ext = Path(file_name).suffix.lower()
            
            # Don't analyze dangerous executables/scripts
            if file_ext in DANGEROUS_EXTENSIONS:
                analysis['risk_indicators'].append('Executable file - skipped vision analysis')
                analysis['analysis'] = 'File type marked as inherently dangerous'
                return analysis
            
            # Skip macro documents from vision analysis (already flagged)
            if file_ext in MACRO_EXTENSIONS:
                analysis['risk_indicators'].append('Macro-enabled document - inherently risky')
                analysis['analysis'] = 'Macro-enabled files pose execution risk'
                return analysis
            
            # Only analyze safe file types
            if file_ext not in SAFE_FOR_ANALYSIS:
                analysis['analysis'] = f'Unsupported file type for analysis: {file_ext}'
                return analysis
            
            # Read file and encode as base64 if it's an image
            if file_ext in {'.png', '.jpg', '.jpeg', '.gif', '.bmp', '.tiff'}:
                analysis = self._analyze_image(file_path, file_name, analysis)
            elif file_ext == '.pdf':
                analysis = self._analyze_pdf(file_path, file_name, analysis)
            elif file_ext in {'.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'}:
                analysis = self._analyze_office_document(file_path, file_name, analysis)
            else:
                analysis['analysis'] = f'File type {file_ext} analysis not yet supported'
        
        except Exception as e:
            analysis['error'] = str(e)
            logger.error(f"Error analyzing attachment {file_name}: {e}")
        
        return analysis
    
    def _analyze_image(self, file_path: str, file_name: str, analysis: Dict) -> Dict:
        """Analyze image files for malicious content"""
        try:
            with open(file_path, 'rb') as f:
                image_data = base64.b64encode(f.read()).decode('utf-8')
            
            # Ask ollama to analyze the image for malicious content
            prompt = """Analyze this image attachment from an email. 
            Identify any signs of:
            1. Phishing attempts or credential theft attempts
            2. Malware distribution
            3. Social engineering
            4. Suspicious QR codes or links
            5. Tech support scams
            6. Any other suspicious content
            
            Provide a brief assessment of the risk level (Low/Medium/High/Critical)."""
            
            response = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "images": [image_data],
                    "stream": False
                },
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                result = response.json()
                analysis_text = result.get('response', '')
                analysis['analysis'] = analysis_text
                
                # Extract risk indicators
                risk_keywords = ['malware', 'phishing', 'scam', 'suspicious', 'dangerous', 
                                'malicious', 'credential', 'steal', 'high risk', 'critical']
                for keyword in risk_keywords:
                    if keyword.lower() in analysis_text.lower():
                        analysis['risk_indicators'].append(f'Detected: {keyword}')
            else:
                analysis['error'] = f"Ollama API error: {response.status_code}"
        
        except Exception as e:
            analysis['error'] = str(e)
        
        return analysis
    
    def _analyze_pdf(self, file_path: str, file_name: str, analysis: Dict) -> Dict:
        """Analyze PDF files (basic analysis without full content extraction)"""
        try:
            # For PDF, we check for suspicious characteristics
            file_size = Path(file_path).stat().st_size
            
            analysis['analysis'] = f"PDF analysis: File size {file_size} bytes"
            
            # Check for suspicious characteristics
            if file_size > 10 * 1024 * 1024:  # > 10MB
                analysis['risk_indicators'].append('Unusually large PDF file')
            
            if 'invoice' in file_name.lower() and file_size < 50000:
                # Small "invoice" PDFs might be suspicious
                analysis['risk_indicators'].append('Small file with invoice-like name (possible phishing)')
        
        except Exception as e:
            analysis['error'] = str(e)
        
        return analysis
    
    def _analyze_office_document(self, file_path: str, file_name: str, analysis: Dict) -> Dict:
        """Analyze Office documents"""
        try:
            file_size = Path(file_path).stat().st_size
            file_ext = Path(file_name).suffix.lower()
            
            analysis['analysis'] = f"Office document analysis: {file_ext}, size {file_size} bytes"
            
            # Check for macro-enabled versions
            if file_ext in {'.docm', '.xlsm', '.pptm'}:
                analysis['risk_indicators'].append('Macro-enabled document detected')
                analysis['risk_indicators'].append('Macros can execute malicious code')
            
            if file_size > 50 * 1024 * 1024:  # > 50MB
                analysis['risk_indicators'].append('Very large Office document')
        
        except Exception as e:
            analysis['error'] = str(e)
        
        return analysis

    def analyze_webpage_screenshot(self, screenshot_path: str, url: str, sender_domain: str = "") -> Dict:
        """Analyze a webpage screenshot to assess legitimacy relative to sender domain."""
        result = {
            'page_state': 'unknown',
            'mentions_sender_domain': False,
            'is_likely_legitimate': False,
            'summary': '',
            'error': None,
            'model_used': self.model,
        }

        try:
            with open(screenshot_path, 'rb') as f:
                image_data = base64.b64encode(f.read()).decode('utf-8')

            sender_text = sender_domain if sender_domain else 'unknown'
            prompt = f"""
You are analyzing a webpage screenshot that was opened from an email URL.

URL: {url}
Expected sender domain: {sender_text}

Return ONLY valid JSON with this schema:
{{
  "page_state": "open|error_404|no_result|blocked|unknown",
  "mentions_sender_domain": true|false,
  "is_likely_legitimate": true|false,
  "summary": "short reason"
}}

Rules:
- Use page_state=error_404 if the screenshot looks like 404/not found/error page.
- Use page_state=no_result if it looks empty/no meaningful content/search no results.
- Use mentions_sender_domain=true only if sender brand/domain is visibly mentioned.
- is_likely_legitimate should be true only when page appears open and content aligns with sender domain.
""".strip()

            response = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "images": [image_data],
                    "stream": False
                },
                timeout=self.timeout
            )

            if response.status_code != 200:
                result['error'] = f"Ollama API error: {response.status_code}"
                return result

            raw_text = response.json().get('response', '')
            parsed = self._extract_json_object(raw_text)
            if not parsed:
                result['summary'] = raw_text[:400]
                return result

            result['page_state'] = str(parsed.get('page_state', 'unknown')).lower()
            result['mentions_sender_domain'] = bool(parsed.get('mentions_sender_domain', False))
            result['is_likely_legitimate'] = bool(parsed.get('is_likely_legitimate', False))
            result['summary'] = str(parsed.get('summary', ''))
            return result
        except Exception as e:
            result['error'] = str(e)
            return result

    def _extract_json_object(self, text: str) -> Dict:
        """Extract the first JSON object from text output."""
        if not text:
            return {}

        text = text.strip()
        try:
            return json.loads(text)
        except Exception:
            pass

        start = text.find('{')
        end = text.rfind('}')
        if start == -1 or end == -1 or end <= start:
            return {}

        candidate = text[start:end + 1]
        try:
            return json.loads(candidate)
        except Exception:
            return {}

    def summarize_analysis(self, analysis_results: Dict) -> Dict:
        """Generate a concise phishing summary from full analysis results using Llama."""
        result = {
            'summary': '',
            'model_used': self.summary_model,
            'error': None,
        }

        try:
            prompt = (
                "You are a phishing email analyst. Summarize the provided analysis results. "
                "Keep it concise, factual, and actionable. Return plain text only with sections: "
                "Verdict, Why, and Recommended Action."
            )

            response = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.summary_model,
                    "prompt": f"{prompt}\n\nAnalysis JSON:\n{json.dumps(analysis_results, ensure_ascii=False)}",
                    "stream": False,
                },
                timeout=self.timeout,
            )

            if response.status_code != 200:
                result['error'] = f"Ollama API error: {response.status_code}"
                return result

            text = response.json().get('response', '').strip()
            result['summary'] = text
            return result
        except Exception as e:
            result['error'] = str(e)
            return result

    def translate_text_to_english(self, text: str) -> Dict:
        """Translate input text to English using Ollama text model."""
        result = {
            'translated_text': text,
            'source_language': 'unknown',
            'error': None,
            'model_used': self.summary_model,
        }

        if not text or not text.strip():
            return result

        try:
            prompt = (
                "Detect the source language and translate the text to natural English. "
                "Return ONLY valid JSON with keys: source_language, translated_text."
            )

            response = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.summary_model,
                    "prompt": f"{prompt}\n\nText:\n{text}",
                    "stream": False,
                },
                timeout=self.timeout,
            )

            if response.status_code != 200:
                result['error'] = f"Ollama API error: {response.status_code}"
                return result

            raw_text = response.json().get('response', '').strip()
            parsed = self._extract_json_object(raw_text)
            if not parsed:
                result['error'] = 'Unable to parse translation JSON response'
                return result

            translated = str(parsed.get('translated_text', '') or '').strip()
            if translated:
                result['translated_text'] = translated
            result['source_language'] = str(parsed.get('source_language', 'unknown')).strip().lower()
            return result
        except Exception as e:
            result['error'] = str(e)
            return result


class BrowserlessAnalyzer:
    """Analyze URLs using Browserless.io"""
    
    def __init__(self):
        self.base_url = BROWSERLESS_BASE_URL
        self.api_key = BROWSERLESS_API_KEY
        self.timeout = BROWSERLESS_TIMEOUT

    def _candidate_urls(self, endpoint: str) -> List[Tuple[str, Dict[str, str]]]:
        """Build Browserless endpoint candidates with header/token auth variants."""
        endpoint = endpoint if endpoint.startswith('/') else f'/{endpoint}'
        base = self.base_url.rstrip('/')
        candidates: List[Tuple[str, Dict[str, str]]] = []

        # Header-based auth (supported by many Browserless deployments)
        header_auth = {'Authorization': f'Bearer {self.api_key}'} if self.api_key else {}
        candidates.append((f"{base}{endpoint}", header_auth))

        # Token query auth fallback (common in Browserless self-hosted/cloud)
        if self.api_key:
            token_sep = '&' if '?' in endpoint else '?'
            candidates.append((f"{base}{endpoint}{token_sep}token={self.api_key}", {}))

        return candidates

    def _post_with_fallback(self, endpoints: List[str], payload: Dict) -> Tuple[Optional[requests.Response], Optional[str]]:
        """Try multiple Browserless endpoints/auth methods and return first successful response."""
        last_error = None

        for endpoint in endpoints:
            for url, headers in self._candidate_urls(endpoint):
                try:
                    response = requests.post(
                        url,
                        json=payload,
                        headers=headers,
                        timeout=self.timeout + 5,
                    )
                    if response.status_code == 200:
                        return response, None

                    # Keep trying if endpoint/auth combination is unsupported.
                    if response.status_code in {401, 403, 404, 405}:
                        last_error = f"{response.status_code} from {url}"
                        continue

                    # For other status codes, return immediately as endpoint was reached.
                    return response, f"{response.status_code} from {url}"
                except requests.exceptions.Timeout:
                    last_error = f"Timeout calling {url}"
                    continue
                except Exception as exc:
                    last_error = str(exc)
                    continue

        return None, last_error
    
    def is_available(self) -> bool:
        """Check if Browserless service is available"""
        try:
            response = requests.get(
                f"{self.base_url}/metrics",
                timeout=5
            )
            return response.status_code == 200
        except Exception:
            # Some deployments disable /metrics; fallback to root probe.
            try:
                probe = requests.get(self.base_url, timeout=5)
                return probe.status_code < 500
            except Exception as e:
                logger.warning(f"Browserless service not available: {e}")
                return False
    
    def analyze_url(self, url: str) -> Dict:
        """
        Analyze URL in a headless browser without executing it
        
        Args:
            url: URL to analyze
        
        Returns:
            Analysis results with safety assessment
        """
        analysis = {
            'url': url,
            'is_safe': None,
            'warnings': [],
            'error': None,
            'page_title': None,
            'redirect_chain': [],
            'status_code': None,
            'content_preview': '',
            'screenshot_path': None,
        }
        
        try:
            screenshot_payload = {
                "url": url,
                "viewport": {"width": 1024, "height": 768},
                "timeout": self.timeout * 1000,
            }
            screenshot_response, screenshot_error = self._post_with_fallback(
                endpoints=['/screenshot', '/chrome/screenshot', '/api/screenshot'],
                payload=screenshot_payload,
            )

            # Some Browserless versions accept only a minimal screenshot payload.
            if screenshot_response is not None and screenshot_response.status_code == 400:
                fallback_response, fallback_error = self._post_with_fallback(
                    endpoints=['/screenshot', '/chrome/screenshot', '/api/screenshot'],
                    payload={"url": url},
                )
                if fallback_response is not None:
                    screenshot_response = fallback_response
                    screenshot_error = fallback_error

            if screenshot_response is None:
                analysis['error'] = f"Browserless screenshot endpoint unavailable: {screenshot_error or 'unknown error'}"
                analysis['warnings'].append('Failed to analyze URL - Browserless endpoint unavailable')
                return analysis

            analysis['status_code'] = screenshot_response.status_code
            
            if screenshot_response.status_code == 200:
                # Screenshot was successful
                analysis['is_safe'] = self._assess_safety(url)

                temp_file = tempfile.NamedTemporaryFile(
                    suffix='.png',
                    prefix='browserless_',
                    delete=False,
                )
                temp_file.write(screenshot_response.content)
                temp_file.close()
                analysis['screenshot_path'] = temp_file.name
                
                # Analyze for suspicious characteristics
                if self._is_suspicious_domain(url):
                    analysis['warnings'].append('Suspicious domain characteristics detected')
                
                if self._is_url_shortener(url):
                    analysis['warnings'].append('URL shortener detected - target unknown')

                # Optional content fetch for 404/no-result hints.
                try:
                    content_response, _ = self._post_with_fallback(
                        endpoints=['/content', '/chrome/content', '/api/content'],
                        payload={"url": url, "timeout": self.timeout * 1000},
                    )
                    if content_response is not None and content_response.status_code == 400:
                        content_response, _ = self._post_with_fallback(
                            endpoints=['/content', '/chrome/content', '/api/content'],
                            payload={"url": url},
                        )
                    if content_response is not None and content_response.status_code == 200:
                        content_text = content_response.text or ''
                        analysis['content_preview'] = content_text[:1200]
                        looks_like_404, looks_like_no_result = self._detect_not_found_signals(content_text)
                        if looks_like_404:
                            analysis['warnings'].append('Browserless content indicates 404/not found')
                        if looks_like_no_result:
                            analysis['warnings'].append('Browserless content indicates no-result page')
                except Exception:
                    # Content endpoint can be unavailable depending on Browserless plan/version.
                    pass
            else:
                # Could indicate malicious content blocked
                response_hint = ''
                try:
                    response_hint = (screenshot_response.text or '').strip()[:200]
                except Exception:
                    response_hint = ''
                analysis['error'] = (
                    f"Browserless error: {screenshot_response.status_code}"
                    f"{f' - {response_hint}' if response_hint else ''}"
                )
                analysis['warnings'].append('Failed to analyze URL - possible malicious content')
        
        except requests.exceptions.Timeout:
            analysis['error'] = 'URL analysis timeout - possible malicious redirect'
            analysis['warnings'].append('Page took too long to load')
        except Exception as e:
            analysis['error'] = str(e)
        
        return analysis
    
    def _assess_safety(self, url: str) -> bool:
        """Assess if URL appears safe based on characteristics"""
        suspicious_keywords = [
            'verify', 'confirm', 'update', 'secure', 'login', 'account',
            'click', 'urgent', 'act', 'reset', 'password'
        ]
        
        url_lower = url.lower()
        
        # Check for suspicious patterns
        for keyword in suspicious_keywords:
            if keyword in url_lower:
                return False
        
        return True
    
    def _is_suspicious_domain(self, url: str) -> bool:
        """Check for suspicious domain characteristics"""
        suspicious_patterns = [
            r'(?:\d{1,3}\.){3}\d{1,3}',  # IP address
            r'https?://[a-z0-9-]*bit\.ly',  # bit.ly shortener
            r'https?://[a-z0-9-]*tinyurl',  # tinyurl shortener
            r'https?://[a-z0-9-]*goo\.gl',  # goo.gl shortener
        ]
        
        import re
        for pattern in suspicious_patterns:
            if re.search(pattern, url):
                return True
        
        return False
    
    def _is_url_shortener(self, url: str) -> bool:
        """Check if URL is a shortener"""
        shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 'short.link', 'is.gd', 'ow.ly']
        return any(shortener in url.lower() for shortener in shorteners)

    def _detect_not_found_signals(self, content_text: str) -> Tuple[bool, bool]:
        """Return tuple: (looks_like_404, looks_like_no_result) with conservative matching."""
        if not content_text:
            return False, False

        lowered = content_text.lower()
        sample = lowered[:5000]

        explicit_404_patterns = [
            r'\b404\b\s*(?:error|not found)?',
            r'\bpage\s+not\s+found\b',
            r'\bthe\s+requested\s+url\s+was\s+not\s+found\b',
            r'\bnot\s+found\s+on\s+this\s+server\b',
            r'\berror\s+404\b',
        ]
        explicit_no_result_patterns = [
            r'\bno\s+results\s+found\b',
            r'\bno\s+result\b',
            r'\bnothing\s+found\b',
            r'\b0\s+results\b',
        ]

        looks_like_404 = any(re.search(pattern, sample) for pattern in explicit_404_patterns)
        looks_like_no_result = any(re.search(pattern, sample) for pattern in explicit_no_result_patterns)

        # Suppress noisy false positives on common legitimate pages.
        benign_markers = ['google', 'youtube', 'wikipedia', 'github', 'microsoft']
        if any(marker in sample for marker in benign_markers):
            if looks_like_404 and not re.search(r'\bpage\s+not\s+found\b|\berror\s+404\b', sample):
                looks_like_404 = False
            if looks_like_no_result and not re.search(r'\bno\s+results\s+found\b', sample):
                looks_like_no_result = False

        return looks_like_404, looks_like_no_result


class VirusTotalAnalyzer:
    """Analyze domains, URLs, and file hashes via VirusTotal v3 API."""

    _recent_failures: Dict[str, Dict] = {}

    def __init__(self):
        self.base_url = VIRUSTOTAL_BASE_URL.rstrip('/')
        self.api_key = VIRUSTOTAL_API_KEY
        self.timeout = VIRUSTOTAL_TIMEOUT
        self.max_retries = max(0, VIRUSTOTAL_MAX_RETRIES)
        self.retry_backoff = max(0.1, VIRUSTOTAL_RETRY_BACKOFF)
        self.retry_jitter = max(0.0, VIRUSTOTAL_RETRY_JITTER)
        self.failure_cache_ttl = max(1, VIRUSTOTAL_FAILURE_CACHE_TTL)

    def is_available(self) -> bool:
        """Check whether VirusTotal integration is configured."""
        return bool(self.api_key)

    def _headers(self) -> Dict[str, str]:
        return {'x-apikey': self.api_key}

    def _normalize_stats(self, payload: Dict) -> Dict:
        attrs = payload.get('data', {}).get('attributes', {}) if isinstance(payload, dict) else {}
        stats = attrs.get('last_analysis_stats', {}) if isinstance(attrs, dict) else {}
        return {
            'malicious': int(stats.get('malicious', 0) or 0),
            'suspicious': int(stats.get('suspicious', 0) or 0),
            'harmless': int(stats.get('harmless', 0) or 0),
            'undetected': int(stats.get('undetected', 0) or 0),
            'reputation': attrs.get('reputation', 0),
            'last_analysis_date': attrs.get('last_analysis_date'),
        }

    def _request_with_retry(self, method: str, path: str, **kwargs) -> requests.Response:
        """Perform a VirusTotal request with retry/backoff on timeout and transient errors."""
        request_key = self._build_request_key(method, path, kwargs)
        cached_error = self._get_cached_failure(request_key)
        if cached_error:
            raise RuntimeError(f"Cached recent VirusTotal failure: {cached_error}")

        url = f"{self.base_url}{path}"
        last_exc = None
        transient_statuses = {429, 500, 502, 503, 504}

        for attempt in range(self.max_retries + 1):
            try:
                response = requests.request(
                    method=method,
                    url=url,
                    headers=self._headers(),
                    timeout=self.timeout,
                    **kwargs,
                )
                if response.status_code in transient_statuses and attempt < self.max_retries:
                    time.sleep(self._retry_delay(attempt))
                    continue
                if response.status_code in transient_statuses:
                    self._cache_failure(request_key, f"HTTP {response.status_code}")
                return response
            except (requests.Timeout, requests.ConnectionError) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    time.sleep(self._retry_delay(attempt))
                    continue
                self._cache_failure(request_key, str(exc))
                raise
            except Exception as exc:
                self._cache_failure(request_key, str(exc))
                raise

        if last_exc:
            self._cache_failure(request_key, str(last_exc))
            raise last_exc
        raise RuntimeError('VirusTotal request failed unexpectedly')

    def _retry_delay(self, attempt: int) -> float:
        """Return exponential backoff delay with optional jitter."""
        base_delay = self.retry_backoff * (2 ** attempt)
        jitter = random.uniform(0.0, self.retry_jitter) if self.retry_jitter > 0 else 0.0
        return base_delay + jitter

    def _build_request_key(self, method: str, path: str, kwargs: Dict) -> str:
        """Build a stable key used to cache repeated VT failures."""
        data = kwargs.get('data')
        params = kwargs.get('params')
        body = data if data is not None else params
        if isinstance(body, (dict, list)):
            body_repr = json.dumps(body, sort_keys=True)
        else:
            body_repr = str(body or '')
        return f"{method.upper()}::{path}::{body_repr}"

    def _get_cached_failure(self, request_key: str) -> Optional[str]:
        """Return cached failure message when not expired."""
        cached = VirusTotalAnalyzer._recent_failures.get(request_key)
        if not cached:
            return None

        if cached.get('expires_at', 0) <= time.time():
            VirusTotalAnalyzer._recent_failures.pop(request_key, None)
            return None

        return cached.get('error')

    def _cache_failure(self, request_key: str, error: str) -> None:
        """Cache recent VT failure to avoid repeated immediate retries for same request."""
        VirusTotalAnalyzer._recent_failures[request_key] = {
            'error': error,
            'expires_at': time.time() + self.failure_cache_ttl,
        }

    def get_domain_report(self, domain: str) -> Dict:
        """Get VirusTotal report for a domain."""
        result = {'domain': domain, 'stats': {}, 'error': None}
        if not self.is_available() or not domain:
            result['error'] = 'VirusTotal API key not configured'
            return result

        try:
            response = self._request_with_retry('GET', f"/domains/{domain}")
            if response.status_code != 200:
                result['error'] = f"VirusTotal domain lookup failed: {response.status_code}"
                return result

            payload = response.json()
            result['stats'] = self._normalize_stats(payload)
            return result
        except Exception as exc:
            result['error'] = str(exc)
            return result

    def get_url_report(self, url: str) -> Dict:
        """Get VirusTotal report for a URL, with scan fallback when unknown."""
        result = {'url': url, 'stats': {}, 'queued': False, 'error': None}
        if not self.is_available() or not url:
            result['error'] = 'VirusTotal API key not configured'
            return result

        url_id = base64.urlsafe_b64encode(url.encode('utf-8')).decode('utf-8').strip('=')

        try:
            response = self._request_with_retry('GET', f"/urls/{url_id}")

            if response.status_code == 200:
                payload = response.json()
                result['stats'] = self._normalize_stats(payload)
                return result

            if response.status_code == 404:
                submit_response = self._request_with_retry('POST', '/urls', data={'url': url})
                if submit_response.status_code in {200, 202}:
                    result['queued'] = True
                    result['error'] = 'URL submitted to VirusTotal; analysis is pending.'
                    return result

            result['error'] = f"VirusTotal URL lookup failed: {response.status_code}"
            return result
        except Exception as exc:
            result['error'] = str(exc)
            return result

    def hash_file_sha256(self, file_path: str) -> str:
        """Calculate SHA-256 hash for a file path."""
        sha256 = hashlib.sha256()
        with open(file_path, 'rb') as file_obj:
            for chunk in iter(lambda: file_obj.read(8192), b''):
                sha256.update(chunk)
        return sha256.hexdigest()

    def get_file_hash_report(self, sha256_hash: str) -> Dict:
        """Get VirusTotal report for a SHA-256 file hash."""
        result = {'sha256': sha256_hash, 'stats': {}, 'error': None}
        if not self.is_available() or not sha256_hash:
            result['error'] = 'VirusTotal API key not configured'
            return result

        try:
            response = self._request_with_retry('GET', f"/files/{sha256_hash}")

            if response.status_code != 200:
                result['error'] = f"VirusTotal file-hash lookup failed: {response.status_code}"
                return result

            payload = response.json()
            result['stats'] = self._normalize_stats(payload)
            return result
        except Exception as exc:
            result['error'] = str(exc)
            return result


class DomainBlacklistAnalyzer:
    """Check sender domains against online blacklist intelligence feeds."""

    def __init__(self):
        self.base_url = DOMAIN_BLACKLIST_BASE_URL
        self.timeout = DOMAIN_BLACKLIST_TIMEOUT

    def is_available(self) -> bool:
        """This service uses a public endpoint and is always available when internet is reachable."""
        return bool(self.base_url)

    def lookup_domain(self, domain: str) -> Dict:
        """Query URLhaus host endpoint for known malicious activity on a domain."""
        result = {
            'domain': domain,
            'blacklisted': False,
            'source': 'URLhaus',
            'threat_entries': 0,
            'url_count': 0,
            'firstseen': None,
            'lastseen': None,
            'error': None,
        }

        if not domain:
            result['error'] = 'Domain is empty'
            return result

        try:
            response = requests.post(
                self.base_url,
                data={'host': domain},
                timeout=self.timeout,
            )

            if response.status_code != 200:
                result['error'] = f'Blacklist lookup failed: {response.status_code}'
                return result

            payload = response.json()
            query_status = payload.get('query_status')

            if query_status in {'ok', 'ok_no_results'}:
                urls = payload.get('urls') or []
                if isinstance(urls, list) and urls:
                    result['blacklisted'] = True
                    result['url_count'] = len(urls)
                    active_entries = [entry for entry in urls if entry.get('url_status') == 'online']
                    result['threat_entries'] = len(active_entries) if active_entries else len(urls)
                    result['firstseen'] = urls[0].get('date_added')
                    result['lastseen'] = urls[-1].get('date_added')
            else:
                result['error'] = f'Unexpected blacklist status: {query_status}'

            return result
        except Exception as exc:
            result['error'] = str(exc)
            return result


class AttachmentAnalyzer:
    """Safe attachment analysis without execution"""
    
    @staticmethod
    def get_file_info(file_path: str, file_name: str) -> Dict:
        """Get safe file information without executing"""
        info = {
            'file_name': file_name,
            'file_size': 0,
            'file_ext': None,
            'is_dangerous': False,
            'is_macro_enabled': False,
            'is_safe_for_analysis': False,
            'risk_factors': []
        }
        
        try:
            path = Path(file_path)
            file_ext = path.suffix.lower()
            
            info['file_ext'] = file_ext
            info['file_size'] = path.stat().st_size
            info['is_dangerous'] = file_ext in DANGEROUS_EXTENSIONS
            info['is_macro_enabled'] = file_ext in MACRO_EXTENSIONS
            info['is_safe_for_analysis'] = file_ext in SAFE_FOR_ANALYSIS
            
            # Analyze risk factors
            if info['is_dangerous']:
                info['risk_factors'].append(f'Executable file type: {file_ext}')
            
            if info['is_macro_enabled']:
                info['risk_factors'].append('Macro-enabled document - can execute code')
            
            # Check for suspicious double extensions
            if file_name.count('.') > 1:
                parts = file_name.split('.')
                if parts[-2] in {'exe', 'bat', 'cmd', 'scr'}:
                    info['risk_factors'].append('Suspicious double extension detected')
            
            # Check file size
            if info['file_size'] > 50 * 1024 * 1024:  # > 50MB
                info['risk_factors'].append('Very large file')
            
            # Check for common phishing attachment names
            suspicious_names = [
                'invoice', 'receipt', 'statement', 'urgent', 'verify',
                'confirm', 'update', 'alert', 'warning', 'document'
            ]
            if any(name in file_name.lower() for name in suspicious_names):
                if file_ext not in {'.pdf', '.xlsx', '.docx'}:
                    info['risk_factors'].append('Suspicious file name with suspicious extension')
        
        except Exception as e:
            info['risk_factors'].append(f'Error analyzing file: {str(e)}')
        
        return info
    
    @staticmethod
    def validate_attachment_safety(file_path: str, file_name: str) -> Tuple[bool, List[str]]:
        """
        Validate attachment is safe (not executable)
        
        Returns:
            (is_safe, risk_factors)
        """
        risk_factors = []
        
        try:
            path = Path(file_path)
            
            # Check file exists
            if not path.exists():
                return False, ['File does not exist']
            
            # Check file extension
            file_ext = path.suffix.lower()
            
            if file_ext in DANGEROUS_EXTENSIONS:
                risk_factors.append(f'Dangerous file extension: {file_ext}')
                return False, risk_factors
            
            if file_ext in MACRO_EXTENSIONS:
                risk_factors.append(f'Macro-enabled file: {file_ext}')
                return False, risk_factors
            
            # Check file magic bytes (basic signature checking)
            with open(file_path, 'rb') as f:
                magic = f.read(4)
            
            # Common executable signatures
            if magic.startswith(b'MZ'):  # PE executable
                risk_factors.append('PE executable file detected')
                return False, risk_factors
            
            if magic.startswith(b'\\x7fELF'):  # ELF executable
                risk_factors.append('ELF executable file detected')
                return False, risk_factors
            
            return True, risk_factors
        
        except Exception as e:
            risk_factors.append(f'Error validating file: {str(e)}')
            return False, risk_factors
