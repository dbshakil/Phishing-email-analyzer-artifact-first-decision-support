"""
Phishing Email Analyzer : artifact first decision support
A comprehensive tool for analyzing emails to detect phishing attempts
"""

import os
import re
import json
import logging
import copy
from typing import Dict, List, Tuple
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse
from collections import Counter
from pathlib import Path
from langdetect import detect, DetectorFactory, LangDetectException
from deep_translator import GoogleTranslator

from header_analyzer import HeaderAnalyzer
from external_services import (
    OllamaAnalyzer,
    BrowserlessAnalyzer,
    AttachmentAnalyzer,
    VirusTotalAnalyzer,
    DomainBlacklistAnalyzer,
)
from config import (
    LEARNING_ENABLED,
    LEARNING_SAMPLES_DIR,
    LEARNING_CACHE_FILE,
    LEARNING_MAX_FILES,
)

# Setup logging
logger = logging.getLogger(__name__)
DetectorFactory.seed = 0


class PhishingAnalyzer:
    """Main class for analyzing phishing emails"""

    _learned_indicator_cache: Dict[str, Dict] = {}
    _url_validation_cache: Dict[str, Dict] = {}
    
    def __init__(self, use_external_services: bool = True):
        """Initialize the analyzer with phishing indicators and external services"""
        self.phishing_keywords = [
            'verify', 'confirm', 'update', 'validate', 'urgent', 'act now',
            'click here', 'secure', 'account', 'password', 'reset', 're-enter',
            'suspended', 'limited', 'restricted', 'unusual activity', 'unauthorized',
            'alert', 'notice', 'immediately', 'required', 'claim', 'prize',
            'winner', 'congratulations', 'refund', 'expire', 'expire soon',
            'invoice', 'order confirmation', 'billing support', 'dispute', 'cancellation'
        ]
        
        self.suspicious_domains = [
            'bit.ly', 'tinyurl', 'short.link', 'goo.gl', 't.co', 'is.gd', 'ow.ly'
        ]
        self.learned_suspicious_domains = set()
        
        self.legitimate_tlds = [
            '.com', '.org', '.edu', '.gov', '.net', '.co', '.uk',
            '.de', '.fr', '.it', '.es', '.nl', '.be', '.ch', '.at'
        ]
        self.trusted_domains = {
            'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com',
            'live.com', 'yahoo.com', 'yahoo.co.uk', 'linkedin.com'
        }
        
        # Initialize external services
        self.use_external_services = use_external_services
        self.header_analyzer = HeaderAnalyzer()
        self.virustotal_analyzer = VirusTotalAnalyzer()
        self.domain_blacklist_analyzer = DomainBlacklistAnalyzer()

        if LEARNING_ENABLED:
            self._apply_learned_indicators()
        
        if use_external_services:
            self.ollama_analyzer = OllamaAnalyzer()
            self.browserless_analyzer = BrowserlessAnalyzer()
            self.attachment_analyzer = AttachmentAnalyzer()
            
            # Log service availability
            ollama_available = self.ollama_analyzer.is_available()
            browserless_available = self.browserless_analyzer.is_available()
            
            logger.info(f"Ollama service available: {ollama_available}")
            logger.info(f"Browserless service available: {browserless_available}")
            logger.info(f"VirusTotal API configured: {self.virustotal_analyzer.is_available()}")
            logger.info(f"Domain blacklist service configured: {self.domain_blacklist_analyzer.is_available()}")

    def _apply_learned_indicators(self) -> None:
        """Load learned indicators from sample emails and apply them to runtime checks."""
        project_root = Path(__file__).resolve().parent
        samples_dir = project_root / LEARNING_SAMPLES_DIR
        cache_key = f"{samples_dir.resolve()}::{LEARNING_MAX_FILES}"

        if cache_key in PhishingAnalyzer._learned_indicator_cache:
            learned_data = PhishingAnalyzer._learned_indicator_cache[cache_key]
        else:
            learned_data = self._load_or_build_learned_data(samples_dir, project_root)
            PhishingAnalyzer._learned_indicator_cache[cache_key] = learned_data

        learned_keywords = learned_data.get('learned_keywords', [])
        learned_domains = learned_data.get('learned_domains', [])

        for keyword in learned_keywords:
            if keyword not in self.phishing_keywords:
                self.phishing_keywords.append(keyword)

        self.learned_suspicious_domains = set(learned_domains)

    def _load_or_build_learned_data(self, samples_dir: Path, project_root: Path) -> Dict:
        """Load cached learning data when valid or rebuild from sample emails."""
        if not samples_dir.exists() or not samples_dir.is_dir():
            return {'learned_keywords': [], 'learned_domains': []}

        fingerprint = self._sample_fingerprint(samples_dir)
        cache_path = project_root / LEARNING_CACHE_FILE

        if cache_path.exists():
            try:
                with open(cache_path, 'r', encoding='utf-8') as cache_file:
                    cached = json.load(cache_file)
                if cached.get('fingerprint') == fingerprint:
                    return {
                        'learned_keywords': cached.get('learned_keywords', []),
                        'learned_domains': cached.get('learned_domains', []),
                    }
            except Exception as exc:
                logger.warning(f"Unable to read learning cache: {exc}")

        learned = self._learn_from_sample_emails(samples_dir)
        cache_payload = {
            'fingerprint': fingerprint,
            'learned_keywords': learned.get('learned_keywords', []),
            'learned_domains': learned.get('learned_domains', []),
        }

        try:
            with open(cache_path, 'w', encoding='utf-8') as cache_file:
                json.dump(cache_payload, cache_file, indent=2)
        except Exception as exc:
            logger.warning(f"Unable to write learning cache: {exc}")

        return learned

    def _sample_fingerprint(self, samples_dir: Path) -> str:
        """Build a lightweight fingerprint for sample-emails content."""
        eml_files = [path for path in samples_dir.iterdir() if path.suffix.lower() == '.eml']
        if not eml_files:
            return f"0:0:{LEARNING_MAX_FILES}"

        latest_mtime = max(int(path.stat().st_mtime) for path in eml_files)
        return f"{len(eml_files)}:{latest_mtime}:{LEARNING_MAX_FILES}"

    def _learn_from_sample_emails(self, samples_dir: Path) -> Dict:
        """Learn recurring phishing tokens and domains from local .eml samples."""
        eml_files = sorted(path for path in samples_dir.iterdir() if path.suffix.lower() == '.eml')
        eml_files = eml_files[: max(0, LEARNING_MAX_FILES)]

        if not eml_files:
            return {'learned_keywords': [], 'learned_domains': []}

        token_docs = Counter()
        subject_token_docs = Counter()
        domain_counts = Counter()

        for path in eml_files:
            try:
                with open(path, 'rb') as eml_file:
                    message = BytesParser(policy=policy.default).parse(eml_file)

                subject = str(message.get('subject', '') or '')
                body = self._extract_message_text(message)

                subject_tokens = set(self._tokenize_for_learning(subject))
                combined_tokens = set(self._tokenize_for_learning(f"{subject}\n{body}"))

                subject_token_docs.update(subject_tokens)
                token_docs.update(combined_tokens)

                for url in re.findall(r'(?:https?://|//)[^\s<>"{}|\\^`\[\]]+', body):
                    normalized_url = f"http:{url}" if url.startswith('//') else url
                    domain = urlparse(normalized_url).netloc.lower().split(':')[0].strip('.')
                    if domain.startswith('www.'):
                        domain = domain[4:]
                    if domain:
                        domain_counts[domain] += 1
            except Exception:
                continue

        total_docs = len(eml_files)
        token_threshold = max(12, int(total_docs * 0.015))
        subject_threshold = max(6, int(total_docs * 0.008))
        domain_threshold = max(4, int(total_docs * 0.004))

        suspicious_seed_tokens = {
            'invoice', 'order', 'payment', 'verify', 'urgent', 'account', 'password',
            'refund', 'billing', 'support', 'dispute', 'claim', 'winner', 'prize',
            'delivery', 'confirm', 'security', 'suspended', 'limited', 'action',
            'click', 'unsubscribe', 'reward', 'offer', 'lottery', 'transfer', 'crypto'
        }
        ignored_tokens = {
            'http', 'https', 'html', 'body', 'style', 'font', 'width', 'height',
            'class', 'table', 'color', 'padding', 'margin', 'nbsp', 'center',
            'gmail', 'outlook', 'microsoft', 'message', 'received', 'subject',
            'charset', 'content', 'type', 'return', 'path', 'delivery'
        }
        benign_domains = {
            'fonts.googleapis.com', 'fonts.gstatic.com', 'i.imgur.com', 'imgur.com',
            'cloudfront.net', 'google.com', 'microsoft.com', 'outlook.com'
        }

        learned_keywords = []
        for token, doc_count in token_docs.items():
            if token in ignored_tokens:
                continue
            if doc_count < token_threshold:
                continue
            if token in suspicious_seed_tokens or subject_token_docs[token] >= subject_threshold:
                learned_keywords.append((token, doc_count))

        learned_keywords = [token for token, _ in sorted(learned_keywords, key=lambda item: (-item[1], item[0]))[:80]]

        learned_domains = [
            domain
            for domain, count in domain_counts.items()
            if count >= domain_threshold and domain not in benign_domains
        ]
        learned_domains = sorted(set(learned_domains))[:120]

        logger.info(
            f"Learned indicators from {total_docs} samples: "
            f"{len(learned_keywords)} keywords, {len(learned_domains)} domains"
        )

        return {
            'learned_keywords': learned_keywords,
            'learned_domains': learned_domains,
        }

    def _extract_message_text(self, message) -> str:
        """Extract text content from parsed email message for learning."""
        if message.is_multipart():
            chunks = []
            for part in message.walk():
                content_type = part.get_content_type()
                if content_type not in {'text/plain', 'text/html'}:
                    continue
                if part.get_content_disposition() == 'attachment':
                    continue
                try:
                    payload = part.get_content()
                    if isinstance(payload, str):
                        chunks.append(payload)
                except Exception:
                    continue
            return '\n'.join(chunks)

        try:
            payload = message.get_content()
            return payload if isinstance(payload, str) else ''
        except Exception:
            return ''

    def _tokenize_for_learning(self, text: str) -> List[str]:
        """Tokenize text into normalized words suitable for corpus learning."""
        if not text:
            return []
        return re.findall(r'[a-z][a-z0-9-]{3,24}', text.lower())

    def _extract_sender_domain(self, sender: str) -> str:
        """Extract sender domain from plain or display-name sender strings."""
        if not sender:
            return ''

        sender = sender.strip()
        match = re.search(r'<([^>]+)>', sender)
        if match:
            sender = match.group(1)

        if '@' not in sender:
            return ''

        domain = sender.split('@', 1)[1].lower().strip()
        if domain.startswith('www.'):
            domain = domain[4:]
        return domain

    def _apply_analyst_review(self, analyst_review: Dict) -> Dict:
        """Capture analyst verdict metadata without altering model scoring."""
        decision = str(analyst_review.get('decision', '') or '').strip().lower()
        notes = str(analyst_review.get('notes', '') or '').strip()

        return {
            'decision': decision,
            'notes': notes,
        }

    def _is_learned_suspicious_domain(self, domain: str) -> bool:
        """Check whether a domain matches learned suspicious domains."""
        if not domain or not self.learned_suspicious_domains:
            return False

        normalized = domain.lower().split(':')[0].strip('.')
        if normalized.startswith('www.'):
            normalized = normalized[4:]

        if normalized in self.trusted_domains:
            return False

        for learned in self.learned_suspicious_domains:
            if normalized == learned or normalized.endswith(f'.{learned}'):
                return True
        return False

    def _url_cache_key(self, normalized_url: str, sender_domain: str) -> str:
        """Build a stable cache key for expensive URL validation steps."""
        return f"{normalized_url}|{sender_domain}|external={self.use_external_services}"

    def _clone_cached_url_info(self, cached: Dict) -> Dict:
        """Return a safe deep copy of cached URL analysis data."""
        return copy.deepcopy(cached) if cached else {}

    def _estimate_url_issue_risk(self, issues: List[str]) -> int:
        """Estimate per-URL risk contribution from issue text for cached URL entries."""
        score = 0
        for issue in issues:
            lowered = issue.lower()
            if 'ip address' in lowered:
                score += 35
            elif 'spoof' in lowered:
                score += 30
            elif 'phishing samples' in lowered:
                score += 30
            elif 'shortener' in lowered:
                score += 25
            elif 'unencrypted http' in lowered:
                score += 20
            elif 'suspicious subdomain' in lowered:
                score += 15
            elif 'protocol-relative' in lowered:
                score += 10
            elif 'does not clearly align' in lowered:
                score += 10
            elif 'error parsing' in lowered:
                score += 10
            elif 'inaccessible/error page' in lowered:
                score += 35
            elif 'no-result/empty page' in lowered:
                score += 30
            elif 'could not validate url content' in lowered:
                score += 15
            elif 'could not interpret webpage screenshot' in lowered:
                score += 10
            elif 'aligned with sender domain' in lowered:
                score -= 25
        return score

    def _detect_language(self, text: str) -> str:
        """Detect text language using langdetect with safe fallback behavior."""
        if not text or len(text.strip()) < 20:
            return 'unknown'
        try:
            return detect(text)
        except LangDetectException:
            return 'unknown'

    def _translate_text_for_analysis(self, text: str) -> Dict:
        """Translate non-English text to English for downstream phishing checks."""
        detected_language = self._detect_language(text)
        result = {
            'original_language': detected_language,
            'translated': False,
            'translated_text': text,
            'error': None,
        }

        if detected_language in {'unknown', 'en'} or not text:
            return result

        try:
            translator = self.ollama_analyzer if hasattr(self, 'ollama_analyzer') else OllamaAnalyzer()
            if not translator.is_available():
                raise RuntimeError('Ollama unavailable')

            translated_result = translator.translate_text_to_english(text)
            translated_text = str(translated_result.get('translated_text', '') or '').strip()
            if translated_text:
                result['translated_text'] = translated_text
                result['translated'] = True
            if translated_result.get('error'):
                result['error'] = translated_result['error']
            return result
        except Exception as exc:
            # Fallback translator path for environments without local Ollama.
            try:
                fallback_translated = GoogleTranslator(source='auto', target='en').translate(text)
                if fallback_translated:
                    result['translated_text'] = fallback_translated
                    result['translated'] = True
                    result['error'] = None
                    return result
            except Exception as fallback_exc:
                result['error'] = f"{exc}; fallback failed: {fallback_exc}"
                return result

            result['error'] = str(exc)
            return result

    def _prepare_multilingual_content(self, email_data: Dict) -> Tuple[Dict, Dict]:
        """Normalize subject/body language to English before applying rule-based scoring."""
        prepared = dict(email_data)
        subject_text = str(email_data.get('subject', '') or '')
        body_text = str(email_data.get('body', '') or '')

        subject_translation = self._translate_text_for_analysis(subject_text)
        body_translation = self._translate_text_for_analysis(body_text)

        prepared['subject'] = subject_translation.get('translated_text', subject_text)
        prepared['body'] = body_translation.get('translated_text', body_text)

        translation_meta = {
            'subject': subject_translation,
            'body': body_translation,
            'applied_translation': bool(subject_translation.get('translated') or body_translation.get('translated')),
        }

        return prepared, translation_meta

    def _build_educational_report(self, results: Dict, email_data: Dict) -> Dict:
        """Create a user-facing explanation layer on top of technical findings."""
        risk_level = results.get('risk_level', 'Unknown')
        overall_score = int(results.get('overall_risk_score', 0))
        analyses = results.get('analyses', {})

        trustworthiness = {
            'CRITICAL': 'suspicious',
            'HIGH': 'suspicious',
            'MEDIUM': 'neutral',
            'LOW': 'trustworthy',
            'VERY LOW': 'trustworthy',
        }.get(risk_level, 'neutral')

        title = {
            'CRITICAL': 'Strong phishing indicators detected',
            'HIGH': 'Several serious phishing signals detected',
            'MEDIUM': 'Mixed signals require manual review',
            'LOW': 'Mostly safe, but still review carefully',
            'VERY LOW': 'No major phishing signals detected',
        }.get(risk_level, 'Analysis complete')

        top_findings = []
        for component, details in analyses.items():
            for issue in details.get('issues', []):
                lowered = issue.lower()
                if 'appears safe' in lowered or 'appears legitimate' in lowered or 'no ' in lowered:
                    continue
                top_findings.append({
                    'component': component,
                    'issue': issue,
                    'risk_score': int(details.get('risk_score', 0)),
                })

        top_findings.sort(key=lambda item: item['risk_score'], reverse=True)
        top_findings = top_findings[:5]

        threats = []
        for finding in top_findings:
            issue_lower = finding['issue'].lower()
            severity = 'medium'
            if finding['risk_score'] >= 80 or any(term in issue_lower for term in ['dangerous', 'spoof', 'malware', 'executable']):
                severity = 'high'
            elif finding['risk_score'] <= 25:
                severity = 'low'

            threats.append({
                'title': f"{finding['component'].capitalize()} check",
                'severity': severity,
                'description': finding['issue'],
            })

        explanation_terms = []
        term_catalog = {
            'spf': 'SPF is a sender-authentication control that helps verify whether a server is allowed to send mail for a domain.',
            'dkim': 'DKIM adds a cryptographic signature to an email so the receiver can verify the message was not altered in transit.',
            'dmarc': 'DMARC tells receiving mail systems how to handle mail that fails SPF or DKIM alignment checks.',
            'url shortener': 'A URL shortener hides the final destination, which makes manual trust checks harder.',
            'spoofing': 'Spoofing means an email or domain is designed to look like a trusted sender while actually being different.',
            'http': 'HTTP links are unencrypted and provide weaker protection than HTTPS.',
            'macro': 'A macro-enabled file can run embedded automation code, which is sometimes abused by malware.',
        }

        findings_blob = json.dumps(results).lower()
        for term, explanation in term_catalog.items():
            if term in findings_blob:
                explanation_terms.append({'term': term.upper() if term in {'spf', 'dkim', 'dmarc'} else term.title(), 'explanation': explanation})

        recommended_actions = []
        if overall_score >= 80:
            recommended_actions.extend([
                'Do not open attachments or click links from this message.',
                'Escalate the message to your security team or reporting mailbox immediately.',
            ])
        elif overall_score >= 40:
            recommended_actions.extend([
                'Verify the sender through a known-good channel before taking action.',
                'Inspect any linked domain and attachment purpose before interacting with the email.',
            ])
        else:
            recommended_actions.extend([
                'No major phishing indicators were found, but standard email hygiene still applies.',
                'If the message requests money, credentials, or urgent action, validate it independently.',
            ])

        if email_data.get('attachments'):
            recommended_actions.append('Treat uploaded attachments as untrusted until business need and file type are confirmed.')

        explanation = (
            f"This message was rated {risk_level} with a score of {overall_score}/100. "
            f"The strongest signals came from {', '.join(sorted({item['component'] for item in top_findings})[:3]) or 'the available evidence'}."
        )

        return {
            'trustworthiness': trustworthiness,
            'title': title,
            'explanation': explanation,
            'threats': threats,
            'recommended_actions': recommended_actions,
            'explanation_terms': explanation_terms,
        }

    def _build_analyst_decision_support(self, results: Dict, email_data: Dict) -> Dict:
        """Create analyst-ready guidance centered on artifacts, not model score."""
        analyses = results.get('analyses', {})

        sender_analysis = analyses.get('sender', {})
        urls_analysis = analyses.get('urls', {})
        attachments_analysis = analyses.get('attachments', {})
        headers_analysis = analyses.get('headers', {})

        sender_domain = self._extract_sender_domain(email_data.get('sender', ''))
        domain_blacklisted = bool(sender_analysis.get('domain_blacklist', {}).get('blacklisted'))
        sender_vt_malicious = int(sender_analysis.get('virustotal', {}).get('stats', {}).get('malicious', 0) or 0)

        urls_found = urls_analysis.get('urls_found', []) if isinstance(urls_analysis, dict) else []
        url_vt_malicious = 0
        for item in urls_found:
            url_vt_malicious += int(item.get('virustotal_url', {}).get('stats', {}).get('malicious', 0) or 0)
            url_vt_malicious += int(item.get('virustotal_domain', {}).get('stats', {}).get('malicious', 0) or 0)

        attachment_vt_malicious = 0
        dangerous_attachment_flag = False
        detailed_attachments = attachments_analysis.get('detailed_analysis', []) if isinstance(attachments_analysis, dict) else []
        for item in detailed_attachments:
            attachment_vt_malicious += int(item.get('virustotal', {}).get('stats', {}).get('malicious', 0) or 0)
            for issue in item.get('issues', []):
                lowered_issue = str(issue).lower()
                if 'dangerous' in lowered_issue or 'executable' in lowered_issue or 'macro-enabled' in lowered_issue:
                    dangerous_attachment_flag = True

        auth = headers_analysis.get('authentication', {}) if isinstance(headers_analysis, dict) else {}
        header_auth_fail = bool(auth) and not (
            bool(auth.get('spf_pass')) and bool(auth.get('dkim_signed')) and bool(auth.get('dmarc_pass'))
        )

        blocking_indicators = []
        if sender_vt_malicious > 0:
            blocking_indicators.append(f"Sender domain has {sender_vt_malicious} VirusTotal malicious detections")
        if url_vt_malicious > 0:
            blocking_indicators.append(f"URLs/domains in message have {url_vt_malicious} VirusTotal malicious detections")
        if attachment_vt_malicious > 0:
            blocking_indicators.append(f"Attachment hashes have {attachment_vt_malicious} VirusTotal malicious detections")
        if domain_blacklisted:
            source = sender_analysis.get('domain_blacklist', {}).get('source', 'online blacklist')
            blocking_indicators.append(f"Sender domain appears on {source}")
        if dangerous_attachment_flag:
            blocking_indicators.append('Attachment type indicates executable or macro-enabled risk')
        if header_auth_fail:
            blocking_indicators.append('Header authentication checks show SPF/DKIM/DMARC misalignment')

        total_vt_malicious = sender_vt_malicious + url_vt_malicious + attachment_vt_malicious
        confidence_score = min(100, max(40, 45 + (len(blocking_indicators) * 10)))
        if confidence_score >= 80:
            confidence = 'high'
        elif confidence_score >= 60:
            confidence = 'medium'
        else:
            confidence = 'low'

        rationale = ['Automated scoring is suppressed in analyst mode; review artifacts below for final disposition.']
        if sender_domain:
            rationale.append(f"Sender domain under review: {sender_domain}.")
        if total_vt_malicious > 0:
            rationale.append(f"VirusTotal malicious detections across evidence: {total_vt_malicious}.")
        if domain_blacklisted:
            rationale.append('Sender domain appears in an online threat-intelligence blacklist.')
        if dangerous_attachment_flag:
            rationale.append('Attachment extension and/or content pattern indicates high execution risk.')
        if header_auth_fail:
            rationale.append('Header authentication is not fully aligned, increasing spoofing risk.')

        decision_actions = [
            'Set analyst disposition (safe/spam/malicious) using the evidence package.',
            'Document rationale in analyst notes with at least one sender, URL, or attachment artifact.',
            'If uncertain, hold message and request secondary review before release.',
        ]
        if total_vt_malicious > 0 or domain_blacklisted or dangerous_attachment_flag:
            decision_actions.insert(0, 'Prioritize quarantine pending analyst confirmation due to high-risk artifacts.')

        return {
            'analyst_decision_required': True,
            'confidence': confidence,
            'confidence_score': confidence_score,
            'rationale': rationale,
            'blocking_indicators': blocking_indicators,
            'decision_actions': decision_actions,
            'evidence_snapshot': {
                'sender_domain': sender_domain,
                'urls_detected': len(urls_found),
                'attachments_detected': len(attachments_analysis.get('attachments_found', []) if isinstance(attachments_analysis, dict) else []),
                'vt_malicious_total': total_vt_malicious,
            },
        }

    def _apply_virustotal_risk(self, stats: Dict, malicious_weight: int, suspicious_weight: int) -> int:
        """Convert VirusTotal stats into a risk delta for phishing scoring."""
        malicious = int(stats.get('malicious', 0) or 0)
        suspicious = int(stats.get('suspicious', 0) or 0)
        return (malicious * malicious_weight) + (suspicious * suspicious_weight)

    def _apply_virustotal_malicious_risk(self, stats: Dict, malicious_weight: int) -> int:
        """Convert VirusTotal malicious count into a focused risk delta."""
        malicious = int(stats.get('malicious', 0) or 0)
        return malicious * malicious_weight
        
        
    def analyze_email(self, email_data: Dict) -> Dict:
        """
        Main method to analyze an email for phishing characteristics
        
        Args:
            email_data (dict): Dictionary containing email information
                - subject: Email subject line
                - sender: Sender's email address
                - body: Email body content
                - headers: Email headers dict (optional)
                - attachments: List of attachment names OR dict with file paths (optional)
                - attachment_paths: Dict mapping attachment names to file paths (optional)
        
        Returns:
            dict: Analysis results with risk assessment
        """
        results = {
            'overall_risk_score': 0,
            'risk_level': 'Unknown',
            'analyses': {}
        }

        processed_email_data, translation_meta = self._prepare_multilingual_content(email_data)
        results['language_processing'] = translation_meta
        
        # Perform various analyses
        results['analyses']['sender'] = self._analyze_sender(processed_email_data.get('sender', ''))
        results['analyses']['subject'] = self._analyze_subject(processed_email_data.get('subject', ''))
        results['analyses']['body'] = self._analyze_body(processed_email_data.get('body', ''))
        results['analyses']['urls'] = self._analyze_urls(
            processed_email_data.get('body', ''),
            processed_email_data.get('sender', ''),
        )
        
        # Header analysis (new)
        if processed_email_data.get('headers'):
            results['analyses']['headers'] = self._analyze_headers(processed_email_data['headers'])
        
        # Enhanced attachment analysis
        attachment_paths = processed_email_data.get('attachment_paths', {})
        attachments = processed_email_data.get('attachments', [])
        
        # Always include attachment analysis
        if attachments or attachment_paths:
            results['analyses']['attachments'] = self._analyze_attachments_enhanced(
                attachments, attachment_paths
            )
        else:
            # Fallback to empty attachment analysis
            results['analyses']['attachments'] = {
                'attachments_found': [],
                'issues': ['No attachments detected'],
                'risk_score': 0
            }

        # Optional analyst review and allowlist adjustments.
        analyst_review = email_data.get('analyst_review', {}) or {}
        if analyst_review:
            results['analyst_review'] = self._apply_analyst_review(analyst_review)
        
        # Calculate overall risk score
        risk_score = self._calculate_risk_score(results['analyses'])
        results['overall_risk_score'] = risk_score
        results['risk_level'] = self._get_risk_level(risk_score)

        # Analyst decision can explicitly set final disposition.
        analyst_decision = (results.get('analyst_review', {}).get('decision') or '').lower()
        if analyst_decision == 'safe':
            results['overall_risk_score'] = min(results['overall_risk_score'], 19)
            results['risk_level'] = self._get_risk_level(results['overall_risk_score'])
            results['analyst_review']['applied_override'] = 'safe'
        elif analyst_decision == 'spam':
            results['overall_risk_score'] = max(results['overall_risk_score'], 40)
            results['risk_level'] = self._get_risk_level(results['overall_risk_score'])
            results['analyst_review']['applied_override'] = 'spam'
        elif analyst_decision == 'malicious':
            results['overall_risk_score'] = max(results['overall_risk_score'], 80)
            results['risk_level'] = self._get_risk_level(results['overall_risk_score'])
            results['analyst_review']['applied_override'] = 'malicious'

        results['educational_report'] = self._build_educational_report(results, processed_email_data)
        results['analyst_decision_support'] = self._build_analyst_decision_support(results, processed_email_data)

        # Optional Llama summary over full analysis payload.
        if self.use_external_services and hasattr(self, 'ollama_analyzer'):
            try:
                if self.ollama_analyzer.is_available():
                    summary_result = self.ollama_analyzer.summarize_analysis(results)
                    if summary_result.get('summary'):
                        results['llama_summary'] = summary_result['summary']
                    if summary_result.get('error'):
                        results['llama_summary_error'] = summary_result['error']
            except Exception as exc:
                logger.warning(f"Llama summary generation failed: {exc}")
        
        return results
    
    def _analyze_sender(self, sender: str) -> Dict:
        """Analyze sender's email address for suspicious patterns"""
        analysis = {
            'sender': sender,
            'issues': [],
            'risk_score': 0
        }
        
        if not sender:
            analysis['issues'].append('No sender information provided')
            analysis['risk_score'] = 100
            return analysis
        
        # Check for suspicious sender patterns
        if '@' not in sender:
            analysis['issues'].append('Invalid email format')
            analysis['risk_score'] += 30
        else:
            domain = self._extract_sender_domain(sender)
            if not domain:
                analysis['issues'].append('Could not parse sender domain')
                analysis['risk_score'] += 25
                analysis['risk_score'] = min(analysis['risk_score'], 100)
                return analysis
            is_trusted_domain = domain in self.trusted_domains
            
            # Check if domain mimics legitimate services
            if self._is_domain_spoofing(domain):
                analysis['issues'].append(f'Domain appears to spoof legitimate service: {domain}')
                analysis['risk_score'] += 40

            if not is_trusted_domain and self._is_learned_suspicious_domain(domain):
                analysis['issues'].append(f'Domain frequently seen in phishing samples: {domain}')
                analysis['risk_score'] += 25
            
            # Check for suspicious TLD
            if not is_trusted_domain and not any(domain.endswith(tld) for tld in self.legitimate_tlds):
                analysis['issues'].append(f'Suspicious TLD: {domain}')
                analysis['risk_score'] += 20
            
            # Check for free email services used for business
            free_services = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com']
            if domain in free_services and not is_trusted_domain:
                analysis['issues'].append(f'Using free email service instead of business domain: {domain}')
                analysis['risk_score'] += 15
            
            # Check for suspicious characters or numbers
            if re.search(r'[0-9]{4,}', sender.split('@')[0]):
                analysis['issues'].append('Excessive numbers in sender name')
                analysis['risk_score'] += 10

            if self.use_external_services and self.domain_blacklist_analyzer.is_available():
                domain_blacklist = self.domain_blacklist_analyzer.lookup_domain(domain)
                analysis['domain_blacklist'] = domain_blacklist
                if domain_blacklist.get('blacklisted'):
                    analysis['issues'].append(
                        f"Domain appears on online blacklist feed ({domain_blacklist.get('source', 'feed')})"
                    )
                    analysis['risk_score'] += 35

            if self.use_external_services and self.virustotal_analyzer.is_available():
                vt_domain = self.virustotal_analyzer.get_domain_report(domain)
                analysis['virustotal'] = vt_domain
                vt_stats = vt_domain.get('stats', {})
                vt_delta = self._apply_virustotal_malicious_risk(vt_stats, malicious_weight=30)
                if vt_delta > 0:
                    analysis['issues'].append(
                        f"VirusTotal domain malicious detections: {vt_stats.get('malicious', 0)}"
                    )
                    analysis['risk_score'] += vt_delta
        
        if not analysis['issues']:
            analysis['issues'].append('Sender appears legitimate')
        
        analysis['risk_score'] = min(analysis['risk_score'], 100)
        return analysis
    
    def _analyze_subject(self, subject: str) -> Dict:
        """Analyze email subject line for phishing indicators"""
        analysis = {
            'subject': subject,
            'issues': [],
            'risk_score': 0
        }
        
        if not subject:
            analysis['issues'].append('No subject line provided')
            analysis['risk_score'] = 10
            return analysis
        
        subject_lower = subject.lower()
        
        # Check for phishing keywords
        found_keywords = []
        for keyword in self.phishing_keywords:
            if keyword in subject_lower:
                found_keywords.append(keyword)
        
        if found_keywords:
            analysis['issues'].append(f'Phishing keywords found: {", ".join(found_keywords)}')
            analysis['risk_score'] += len(found_keywords) * 10
        
        # Check for urgency indicators
        urgency_words = ['urgent', 'act now', 'immediately', 'asap', 'verify now']
        if any(word in subject_lower for word in urgency_words):
            analysis['issues'].append('Suspicious urgency in subject')
            analysis['risk_score'] += 15
        
        # Check for threat language
        threat_words = ['alert', 'warning', 'suspended', 'locked', 'compromised']
        if any(word in subject_lower for word in threat_words):
            analysis['issues'].append('Threat language detected')
            analysis['risk_score'] += 20
        
        # Check for all caps (common in phishing)
        caps_ratio = sum(1 for c in subject if c.isupper()) / len(subject) if subject else 0
        if caps_ratio > 0.5:
            analysis['issues'].append('Excessive capitalization')
            analysis['risk_score'] += 10
        
        if not analysis['issues']:
            analysis['issues'].append('Subject line appears safe')
        
        analysis['risk_score'] = min(analysis['risk_score'], 100)
        return analysis
    
    def _analyze_body(self, body: str) -> Dict:
        """Analyze email body for phishing indicators"""
        analysis = {
            'body_length': len(body),
            'issues': [],
            'risk_score': 0
        }
        
        if not body:
            analysis['issues'].append('No email body provided')
            analysis['risk_score'] = 5
            return analysis
        
        body_lower = body.lower()
        
        # Check for phishing keywords in body
        found_keywords = []
        for keyword in self.phishing_keywords:
            count = body_lower.count(keyword)
            if count > 0:
                found_keywords.append((keyword, count))
        
        if found_keywords:
            keyword_list = ', '.join([f'{kw} ({count}x)' for kw, count in found_keywords])
            analysis['issues'].append(f'Phishing keywords: {keyword_list}')
            analysis['risk_score'] += sum(count * 5 for _, count in found_keywords)
        
        # Check for requests to click links or download
        click_patterns = [
            r'click\s+(?:here|below|link)',
            r'download\s+(?:here|attachment)',
            r'open\s+(?:link|attachment)',
            r'access\s+(?:here|link)'
        ]
        for pattern in click_patterns:
            if re.search(pattern, body_lower):
                analysis['issues'].append('Suspicious call-to-action detected')
                analysis['risk_score'] += 10
                break
        
        # Check for personal info requests
        if re.search(r'(password|ssn|credit card|bank|account number)', body_lower):
            analysis['issues'].append('Requests for sensitive personal information')
            analysis['risk_score'] += 30
        
        # Check for grammar/spelling errors
        typos = self._count_potential_typos(body)
        if typos > 3:
            analysis['issues'].append(f'Multiple spelling/grammar errors detected ({typos})')
            analysis['risk_score'] += 15
        
        # Check for generic greeting
        if re.search(r'\b(dear\s+user|hello\s+there|dear\s+customer|valued\s+customer|dear\s+client)\b', body_lower):
            analysis['issues'].append('Generic greeting instead of personalization')
            analysis['risk_score'] += 10

        # Invoice/call-support scam pattern from real phishing samples.
        invoice_like = re.search(r'\b(invoice|order\s+confirmation|billing\s+support|payment\s+method)\b', body_lower)
        refund_pressure = re.search(r'\b(refund|cancel(?:lation)?|dispute|charge)\b', body_lower)
        phone_number = re.search(r'\+?\d[\d\-\(\)\s]{7,}\d', body)
        if invoice_like and (refund_pressure or phone_number):
            analysis['issues'].append('Invoice/payment support scam pattern detected')
            analysis['risk_score'] += 35

        if phone_number and re.search(r'\b(call|toll\s*free|billing\s+support)\b', body_lower):
            analysis['issues'].append('Phone-based social engineering indicator detected')
            analysis['risk_score'] += 15

        # Large repeated marker blobs often indicate obfuscated spam templates.
        if re.search(r'(?:[a-f0-9]{8}\+\+\+){4,}', body_lower) or body.count('+++') > 25:
            analysis['issues'].append('Obfuscated bulk-marker content detected in body')
            analysis['risk_score'] += 20

        if re.search(r'(?:href|src)\s*=\s*["\']//', body_lower):
            analysis['issues'].append('Protocol-relative links detected')
            analysis['risk_score'] += 10
        
        if not analysis['issues']:
            analysis['issues'].append('Body content appears safe')
        
        analysis['risk_score'] = min(analysis['risk_score'], 100)
        return analysis
    
    def _analyze_urls(self, body: str, sender: str = '') -> Dict:
        """Extract and analyze URLs for phishing indicators."""
        analysis = {
            'urls_found': [],
            'issues': [],
            'risk_score': 0
        }

        sender_domain = self._extract_sender_domain(sender)

        # Extract URLs from body
        url_pattern = r'(?:https?://|//)[^\s<>"{}|\\^`\[\]]+'
        urls = re.findall(url_pattern, body)

        if not urls:
            analysis['issues'].append('No URLs found in email body')
            return analysis

        for url in urls:
            url_info = {
                'url': url,
                'issues': []
            }

            try:
                normalized_url = f'http:{url}' if url.startswith('//') else url
                parsed = urlparse(normalized_url)
                domain = parsed.netloc.lower().split('@')[-1].split(':')[0].strip().strip('.')

                if not domain:
                    url_info['issues'].append('Could not parse URL domain')
                    analysis['risk_score'] += 15
                    analysis['urls_found'].append(url_info)
                    continue

                cache_key = self._url_cache_key(normalized_url, sender_domain)
                cached_url_info = PhishingAnalyzer._url_validation_cache.get(cache_key)
                if cached_url_info:
                    cloned_cached = self._clone_cached_url_info(cached_url_info)
                    analysis['risk_score'] += self._estimate_url_issue_risk(cloned_cached.get('issues', []))
                    analysis['urls_found'].append(cloned_cached)
                    continue

                if url.startswith('//'):
                    url_info['issues'].append('Protocol-relative URL detected')
                    analysis['risk_score'] += 10

                # Check for URL shorteners
                if any(short in domain for short in self.suspicious_domains):
                    url_info['issues'].append('URL shortener detected')
                    analysis['risk_score'] += 25

                if self._is_learned_suspicious_domain(domain):
                    url_info['issues'].append('Domain frequently seen in phishing samples')
                    analysis['risk_score'] += 30

                # Check for suspicious domain patterns
                if self._is_domain_spoofing(domain):
                    url_info['issues'].append('Domain appears to spoof legitimate service')
                    analysis['risk_score'] += 30

                # Check for IP address instead of domain
                if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
                    url_info['issues'].append('Using IP address instead of domain')
                    analysis['risk_score'] += 35

                # Check for suspicious subdomains
                if domain.count('.') > 2:
                    url_info['issues'].append('Suspicious subdomain structure')
                    analysis['risk_score'] += 15

                # Check if HTTP instead of HTTPS
                if normalized_url.startswith('http://'):
                    url_info['issues'].append('Unencrypted HTTP connection')
                    analysis['risk_score'] += 20

                if self.use_external_services and self.virustotal_analyzer.is_available():
                    vt_url = self.virustotal_analyzer.get_url_report(normalized_url)
                    vt_domain = self.virustotal_analyzer.get_domain_report(domain)
                    url_info['virustotal_url'] = vt_url
                    url_info['virustotal_domain'] = vt_domain

                    vt_url_stats = vt_url.get('stats', {})
                    vt_domain_stats = vt_domain.get('stats', {})
                    vt_url_delta = self._apply_virustotal_malicious_risk(vt_url_stats, malicious_weight=22)
                    vt_domain_delta = self._apply_virustotal_malicious_risk(vt_domain_stats, malicious_weight=16)
                    vt_delta = vt_url_delta + vt_domain_delta
                    if vt_delta > 0:
                        url_info['issues'].append(
                            "VirusTotal malicious detections on URL/domain "
                            f"(url m={vt_url_stats.get('malicious', 0)}; domain m={vt_domain_stats.get('malicious', 0)})"
                        )
                        analysis['risk_score'] += vt_delta

                    if vt_url.get('error'):
                        url_info['issues'].append(f"VirusTotal URL check error: {vt_url['error']}")
                    if vt_domain.get('error'):
                        url_info['issues'].append(f"VirusTotal domain check error: {vt_domain['error']}")

                # Browserless + Ollama page validation
                if self.use_external_services and hasattr(self, 'browserless_analyzer'):
                    if self.browserless_analyzer.is_available():
                        browserless_result = self.browserless_analyzer.analyze_url(normalized_url)
                    else:
                        browserless_result = {
                            'url': normalized_url,
                            'is_safe': None,
                            'warnings': ['Browserless service unavailable'],
                            'error': 'Browserless service unavailable',
                            'page_title': None,
                            'redirect_chain': [],
                            'status_code': None,
                            'content_preview': '',
                            'screenshot_path': None,
                        }

                    url_info['browserless'] = browserless_result

                    if browserless_result.get('error'):
                        url_info['issues'].append('Browserless could not validate URL content')
                        analysis['risk_score'] += 15
                    else:
                        for warning in browserless_result.get('warnings', []):
                            lowered_warning = warning.lower()
                            if '404' in lowered_warning or 'not found' in lowered_warning:
                                url_info['issues'].append('Browserless indicates 404/not-found page')
                                analysis['risk_score'] += 35
                            elif 'no-result' in lowered_warning or 'no result' in lowered_warning:
                                url_info['issues'].append('Browserless indicates no-result page')
                                analysis['risk_score'] += 30

                    screenshot_path = browserless_result.get('screenshot_path') if browserless_result else None
                    if (
                        screenshot_path
                        and hasattr(self, 'ollama_analyzer')
                        and self.ollama_analyzer.is_available()
                    ):
                        vision_result = self.ollama_analyzer.analyze_webpage_screenshot(
                            screenshot_path=screenshot_path,
                            url=normalized_url,
                            sender_domain=sender_domain,
                        )
                        url_info['ollama_page_validation'] = vision_result

                        page_state = vision_result.get('page_state', 'unknown')
                        if page_state in {'error_404', 'blocked'}:
                            url_info['issues'].append('Screenshot indicates inaccessible/error page')
                            analysis['risk_score'] += 35
                        elif page_state == 'no_result':
                            url_info['issues'].append('Screenshot indicates no-result/empty page')
                            analysis['risk_score'] += 30
                        elif page_state == 'open':
                            if sender_domain and vision_result.get('mentions_sender_domain'):
                                url_info['issues'].append('Page content appears aligned with sender domain')
                                analysis['risk_score'] -= 25
                            else:
                                url_info['issues'].append('Page opened but does not clearly align with sender domain')
                                analysis['risk_score'] += 10

                        if vision_result.get('error'):
                            url_info['issues'].append('Ollama could not interpret webpage screenshot')
                            analysis['risk_score'] += 10

                    if screenshot_path and os.path.exists(screenshot_path):
                        try:
                            os.remove(screenshot_path)
                        except OSError:
                            pass

                if not url_info['issues']:
                    url_info['issues'].append('URL appears legitimate')

                PhishingAnalyzer._url_validation_cache[cache_key] = self._clone_cached_url_info(url_info)
                if len(PhishingAnalyzer._url_validation_cache) > 500:
                    oldest_key = next(iter(PhishingAnalyzer._url_validation_cache))
                    PhishingAnalyzer._url_validation_cache.pop(oldest_key, None)

            except Exception as e:
                url_info['issues'].append(f'Error parsing URL: {str(e)}')
                analysis['risk_score'] += 10

            analysis['urls_found'].append(url_info)

        analysis['risk_score'] = min(max(analysis['risk_score'], 0), 100)
        return analysis
    
    def _analyze_attachments(self, attachments: List[str]) -> Dict:
        """Analyze email attachments for suspicious characteristics"""
        analysis = {
            'attachments_found': [],
            'issues': [],
            'risk_score': 0
        }
        
        if not attachments:
            analysis['issues'].append('No attachments detected')
            return analysis
        
        dangerous_extensions = [
            '.exe', '.bat', '.cmd', '.scr', '.pif', '.vbs', '.js',
            '.jar', '.zip', '.rar', '.7z', '.doc', '.docm', '.xls', '.xlsm'
        ]
        
        for attachment in attachments:
            att_lower = attachment.lower()
            analysis['attachments_found'].append(attachment)
            
            # Check for dangerous extensions
            for ext in dangerous_extensions:
                if att_lower.endswith(ext):
                    analysis['issues'].append(f'Dangerous file type: {attachment}')
                    analysis['risk_score'] += 30
                    break
            
            # Check for double extensions
            if att_lower.count('.') >= 2:
                analysis['issues'].append(f'Suspicious double extension: {attachment}')
                analysis['risk_score'] += 20
        
        if not analysis['issues']:
            analysis['issues'].append('Attachments appear safe')
        
        analysis['risk_score'] = min(analysis['risk_score'], 100)
        return analysis
    
    def _analyze_headers(self, headers: Dict[str, str]) -> Dict:
        """Analyze email headers for authentication and spoofing"""
        analysis = self.header_analyzer.analyze_headers(headers)
        return analysis
    
    def _analyze_attachments_enhanced(self, attachments: List[str], 
                                     attachment_paths: Dict[str, str]) -> Dict:
        """
        Enhanced attachment analysis using external services
        
        Args:
            attachments: List of attachment file names
            attachment_paths: Dict mapping attachment names to file paths
        
        Returns:
            Analysis results
        """
        analysis = {
            'attachments_found': [],
            'issues': [],
            'risk_score': 0,
            'detailed_analysis': []
        }
        
        if not attachments and not attachment_paths:
            analysis['issues'].append('No attachments detected')
            return analysis
        
        # Process attachments from the list and paths
        all_attachments = {}
        
        # Add attachments from names only
        for att in attachments:
            if att not in all_attachments:
                all_attachments[att] = None
        
        # Add attachments with file paths
        for att_name, att_path in attachment_paths.items():
            all_attachments[att_name] = att_path
        
        for att_name, att_path in all_attachments.items():
            analysis['attachments_found'].append(att_name)
            att_analysis = {
                'file_name': att_name,
                'issues': [],
                'risk_factors': [],
                'has_file': att_path is not None
            }
            
            # Basic file extension check
            file_ext = Path(att_name).suffix.lower() if att_name else ''
            
            # Check for dangerous executables
            dangerous_extensions = {
                '.exe', '.bat', '.cmd', '.scr', '.pif', '.vbs', '.js', '.jar',
                '.com', '.msi', '.ps1', '.psm1', '.psd1', '.reg', '.asm', '.cpp'
            }
            
            macro_extensions = {'.docm', '.xlsm', '.pptm', '.xlam', '.ppam', '.ppsm'}
            
            if file_ext in dangerous_extensions:
                att_analysis['issues'].append(f'DANGEROUS: Executable file type {file_ext}')
                att_analysis['risk_factors'].append('Executable can run arbitrary code')
                analysis['risk_score'] += 40
            
            if file_ext in macro_extensions:
                att_analysis['issues'].append(f'SUSPICIOUS: Macro-enabled file {file_ext}')
                att_analysis['risk_factors'].append('Macros can execute malicious code')
                analysis['risk_score'] += 35
            
            # Check for double extensions
            if att_name.count('.') >= 2:
                att_analysis['issues'].append(f'Suspicious double extension: {att_name}')
                att_analysis['risk_factors'].append('File extension masking detected')
                analysis['risk_score'] += 25
            
            # If file path is provided, do deeper analysis
            if att_path:
                att_analysis = self._analyze_attachment_safety(att_path, att_name, att_analysis)

                if self.use_external_services and self.virustotal_analyzer.is_available():
                    try:
                        sha256_hash = self.virustotal_analyzer.hash_file_sha256(att_path)
                        vt_file = self.virustotal_analyzer.get_file_hash_report(sha256_hash)
                        att_analysis['sha256'] = sha256_hash
                        att_analysis['virustotal'] = vt_file

                        vt_stats = vt_file.get('stats', {})
                        vt_delta = self._apply_virustotal_risk(vt_stats, malicious_weight=30, suspicious_weight=15)
                        if vt_delta > 0:
                            att_analysis['issues'].append(
                                f"VirusTotal file-hash flags: malicious={vt_stats.get('malicious', 0)}, suspicious={vt_stats.get('suspicious', 0)}"
                            )
                            analysis['risk_score'] += vt_delta
                    except Exception as exc:
                        att_analysis['virustotal_error'] = str(exc)
                
                # Use Ollama for content analysis if service is available and file is safe
                if self.use_external_services and not att_analysis['issues']:
                    att_analysis = self._analyze_attachment_with_ollama(att_path, att_name, att_analysis)
            
            if att_analysis['issues']:
                analysis['issues'].extend(att_analysis['issues'])
                analysis['risk_score'] += 10 if 'DANGEROUS' not in str(att_analysis['issues']) else 0
            
            analysis['detailed_analysis'].append(att_analysis)
        
        if not analysis['issues']:
            analysis['issues'].append('Attachments appear safe')
        
        analysis['risk_score'] = min(analysis['risk_score'], 100)
        return analysis
    
    def _analyze_attachment_safety(self, file_path: str, file_name: str, analysis: Dict) -> Dict:
        """Analyze attachment for safety (file signatures, etc.)"""
        try:
            path = Path(file_path)
            
            if not path.exists():
                analysis['issues'].append(f'File not found: {file_path}')
                return analysis
            
            # Check file size
            file_size = path.stat().st_size
            if file_size > 100 * 1024 * 1024:  # > 100MB
                analysis['issues'].append(f'Very large file: {file_size / 1024 / 1024:.1f} MB')
                analysis['risk_factors'].append('Unusually large file may contain hidden malware')
                analysis['risk_score'] = analysis.get('risk_score', 0) + 15
            
            # Check file magic bytes (signatures) without executing
            with open(file_path, 'rb') as f:
                magic = f.read(4)
            
            # PE executable signature
            if magic.startswith(b'MZ'):
                analysis['issues'].append('PE executable detected (binary analysis only)')
                analysis['risk_factors'].append('Cannot safely analyze - potential malware')
                if 'DANGEROUS' not in analysis['issues'][0] if analysis['issues'] else False:
                    analysis['issues'].insert(0, 'WARNING: File contains executable code')
            
            # ELF executable signature
            if magic.startswith(b'\x7fELF'):
                analysis['issues'].append('ELF executable detected')
                analysis['risk_factors'].append('Cannot safely analyze - potential malware')
            
            # ZIP/RAR archive - could contain executables
            if magic.startswith(b'PK\x03\x04'):  # ZIP
                analysis['risk_factors'].append('ZIP archive - could contain executables')
                analysis['risk_score'] = analysis.get('risk_score', 0) + 5
            
            if magic.startswith(b'Rar!'):  # RAR
                analysis['risk_factors'].append('RAR archive - could contain executables')
                analysis['risk_score'] = analysis.get('risk_score', 0) + 5
        
        except Exception as e:
            analysis['issues'].append(f'Error analyzing file: {str(e)}')
        
        return analysis
    
    def _analyze_attachment_with_ollama(self, file_path: str, file_name: str, analysis: Dict) -> Dict:
        """Use Ollama with qwen2-vl to analyze attachment content"""
        if not self.use_external_services or not self.ollama_analyzer.is_available():
            return analysis
        
        try:
            # Use Ollama to analyze the attachment
            ollama_result = self.ollama_analyzer.analyze_attachment(file_path, file_name)
            
            if ollama_result['error']:
                analysis['issues'].append(f'Ollama analysis error: {ollama_result["error"]}')
            else:
                # Add findings to analysis
                if ollama_result['risk_indicators']:
                    analysis['risk_factors'].extend(ollama_result['risk_indicators'])
                
                if ollama_result['analysis']:
                    analysis['ollama_analysis'] = ollama_result['analysis']
                    
                    # Check for malicious indicators in response
                    malicious_keywords = [
                        'malware', 'phishing', 'scam', 'suspicious', 'dangerous',
                        'malicious', 'credential', 'steal', 'ransomware', 'trojan'
                    ]
                    
                    for keyword in malicious_keywords:
                        if keyword.lower() in ollama_result['analysis'].lower():
                            analysis['issues'].append(f'Ollama detected: {keyword}')
                            analysis['risk_score'] = analysis.get('risk_score', 0) + 20
        
        except Exception as e:
            logger.warning(f"Error in Ollama analysis: {e}")
        
        return analysis
    
    def _is_domain_spoofing(self, domain: str) -> bool:
        """Check if domain appears to spoof legitimate services"""
        legitimate_brands = {
            'apple': ['apple.com', 'icloud.com'],
            'paypal': ['paypal.com'],
            'amazon': ['amazon.com'],
            'google': ['google.com', 'gmail.com'],
            'microsoft': ['microsoft.com', 'outlook.com', 'office.com'],
            'facebook': ['facebook.com'],
            'instagram': ['instagram.com'],
            'twitter': ['twitter.com'],
            'ebay': ['ebay.com']
        }
        
        # Get all legitimate domains
        all_legitimate = set()
        for domains in legitimate_brands.values():
            all_legitimate.update(domains)
        
        if domain in all_legitimate:
            return False
        
        # Extract domain name (without TLD)
        domain_name = domain.split('.')[0].lower()
        
        # Check if it contains brand names (with some character differences allowed)
        for brand in legitimate_brands.keys():
            # Check for exact match or slight variations (1-2 character differences)
            if brand in domain_name or self._is_similar(brand, domain_name):
                return True
        
        return False
    
    def _is_similar(self, str1: str, str2: str) -> bool:
        """Check if two strings are similar (for detecting typosquatting)"""
        # Simple check for similar strings with typos
        if len(str1) == 0 or len(str2) == 0:
            return False
        
        # If strings are too short, require exact match
        if len(str1) < 3 or len(str2) < 3:
            return str1 == str2
        
        # Check if they share most characters
        str1_chars = set(str1)
        str2_chars = set(str2)
        
        common = len(str1_chars & str2_chars)
        max_chars = max(len(str1_chars), len(str2_chars))
        
        # Require 70% or more character similarity
        similarity = common / max_chars
        
        # Also check Levenshtein distance (simple version)
        # Count how many characters need to change
        len_diff = abs(len(str1) - len(str2))
        
        # If length difference is > 2, they're probably not similar
        if len_diff > 2:
            return False
        
        # High character similarity and small length difference = likely typosquatting
        return similarity >= 0.67
    
    def _count_potential_typos(self, text: str) -> int:
        """Estimate number of typos/spelling errors"""
        # Simple heuristic: look for common misspellings and spacing errors
        typo_patterns = [
            r'\b\w*[aeiou]{2,}\w*\b',  # Repeated vowels
            r'\b\w{20,}\b',  # Very long words
            r'[a-z]{3}\s[a-z]{3}\s[a-z]{3}',  # Pattern of very short words
        ]
        
        typo_count = 0
        for pattern in typo_patterns:
            typo_count += len(re.findall(pattern, text.lower()))
        
        return min(typo_count // 5, 10)  # Normalize count
    
    def _calculate_risk_score(self, analyses: Dict) -> int:
        """Calculate overall risk score from individual analyses"""
        scores = []
        weights = {
            'sender': 0.20,
            'subject': 0.12,
            'body': 0.20,
            'urls': 0.18,
            'attachments': 0.20,
            'headers': 0.10  # Authentication and header validation
        }
        
        for component, weight in weights.items():
            if component in analyses and 'risk_score' in analyses[component]:
                scores.append(analyses[component]['risk_score'] * weight)
        
        overall_score = sum(scores) if scores else 0

        # Escalation rule: very risky header authentication results should
        # not be diluted by missing/benign content fields.
        header_score = analyses.get('headers', {}).get('risk_score', 0)
        if header_score >= 90:
            overall_score = max(overall_score, 80)  # CRITICAL floor
        elif header_score >= 80:
            overall_score = max(overall_score, 60)  # HIGH floor

        # Escalation rule: strong content-based phishing patterns with
        # corroborating signals should not remain LOW due averaging.
        body_score = analyses.get('body', {}).get('risk_score', 0)
        subject_score = analyses.get('subject', {}).get('risk_score', 0)
        sender_score = analyses.get('sender', {}).get('risk_score', 0)
        url_score = analyses.get('urls', {}).get('risk_score', 0)
        if body_score >= 90 and (subject_score >= 20 or sender_score >= 30 or url_score >= 40 or header_score >= 25):
            overall_score = max(overall_score, 60)  # HIGH floor

        return min(int(overall_score), 100)
    
    def _get_risk_level(self, score: int) -> str:
        """Convert risk score to risk level"""
        if score >= 80:
            return 'CRITICAL'
        elif score >= 60:
            return 'HIGH'
        elif score >= 40:
            return 'MEDIUM'
        elif score >= 20:
            return 'LOW'
        else:
            return 'VERY LOW'
    
    def generate_report(self, analysis_results: Dict) -> str:
        """Generate a human-readable report from analysis results"""
        report = []
        report.append("=" * 60)
        report.append("PHISHING EMAIL ANALYSIS REPORT")
        report.append("=" * 60)
        report.append("")
        
        # Overall risk assessment
        report.append(f"Overall Risk Score: {analysis_results['overall_risk_score']}/100")
        report.append(f"Risk Level: {analysis_results['risk_level']}")
        language_processing = analysis_results.get('language_processing', {})
        if language_processing:
            subject_meta = language_processing.get('subject', {})
            body_meta = language_processing.get('body', {})
            report.append(
                "Language Processing: "
                f"subject={subject_meta.get('original_language', 'unknown')}, "
                f"body={body_meta.get('original_language', 'unknown')}, "
                f"translated={'yes' if language_processing.get('applied_translation') else 'no'}"
            )
        report.append("")
        
        # Detailed analysis
        report.append("DETAILED ANALYSIS:")
        report.append("-" * 60)
        
        analyses = analysis_results['analyses']
        
        # Sender analysis
        report.append("\n1. SENDER ANALYSIS:")
        report.append(f"   Sender: {analyses['sender']['sender']}")
        report.append(f"   Risk Score: {analyses['sender']['risk_score']}/100")
        report.append("   Issues:")
        for issue in analyses['sender']['issues']:
            report.append(f"   - {issue}")
        
        # Subject analysis
        report.append("\n2. SUBJECT LINE ANALYSIS:")
        report.append(f"   Subject: {analyses['subject']['subject']}")
        report.append(f"   Risk Score: {analyses['subject']['risk_score']}/100")
        report.append("   Issues:")
        for issue in analyses['subject']['issues']:
            report.append(f"   - {issue}")
        
        # Body analysis
        report.append("\n3. EMAIL BODY ANALYSIS:")
        report.append(f"   Body Length: {analyses['body']['body_length']} characters")
        report.append(f"   Risk Score: {analyses['body']['risk_score']}/100")
        report.append("   Issues:")
        for issue in analyses['body']['issues']:
            report.append(f"   - {issue}")
        
        # URL analysis
        report.append("\n4. URL ANALYSIS:")
        if analyses['urls']['urls_found']:
            report.append(f"   URLs Found: {len(analyses['urls']['urls_found'])}")
            report.append(f"   Risk Score: {analyses['urls']['risk_score']}/100")
            for url_info in analyses['urls']['urls_found']:
                report.append(f"   URL: {url_info['url']}")
                for issue in url_info['issues']:
                    report.append(f"   - {issue}")
        else:
            report.append("   No URLs found")
            report.append("   Risk Score: 0/100")
        
        # Header analysis (if available)
        if 'headers' in analyses:
            report.append("\n5. EMAIL HEADER ANALYSIS:")
            header_data = analyses['headers']
            report.append(f"   Headers Analyzed: {header_data.get('headers_found', 0)}")
            report.append(f"   Risk Score: {header_data.get('risk_score', 0)}/100")
            
            auth = header_data.get('authentication', {})
            report.append("   Authentication Results:")
            report.append(f"   - SPF: {auth.get('spf', 'NOT FOUND')} {'✓' if auth.get('spf_pass') else '✗'}")
            report.append(f"   - DKIM: {auth.get('dkim', 'NOT FOUND')} {'✓' if auth.get('dkim_signed') else '✗'}")
            report.append(f"   - DMARC: {auth.get('dmarc', 'NOT FOUND')} {'✓' if auth.get('dmarc_pass') else '✗'}")
            
            report.append("   Issues:")
            for issue in header_data.get('issues', []):
                report.append(f"   - {issue}")
            
            att_analysis_start = 6
        else:
            att_analysis_start = 5
        
        # Attachment analysis
        report.append(f"\n{att_analysis_start}. ATTACHMENT ANALYSIS:")
        if 'attachments_found' in analyses['attachments'] and analyses['attachments']['attachments_found']:
            report.append(f"   Attachments Found: {len(analyses['attachments']['attachments_found'])}")
            report.append(f"   Risk Score: {analyses['attachments'].get('risk_score', 0)}/100")
            
            # Show detailed analysis if available
            if 'detailed_analysis' in analyses['attachments']:
                for att_analysis in analyses['attachments']['detailed_analysis']:
                    report.append(f"\n   File: {att_analysis['file_name']}")
                    if att_analysis.get('issues'):
                        for issue in att_analysis['issues']:
                            report.append(f"   - {issue}")
                    if att_analysis.get('risk_factors'):
                        for factor in att_analysis['risk_factors']:
                            report.append(f"   - Risk: {factor}")
                    if att_analysis.get('ollama_analysis'):
                        report.append(f"   - Vision Analysis: {att_analysis['ollama_analysis'][:200]}...")
            else:
                for issue in analyses['attachments'].get('issues', []):
                    report.append(f"   - {issue}")
        else:
            report.append("   No attachments detected")
            report.append("   Risk Score: 0/100")
        
        # Recommendation
        report.append("\n" + "=" * 60)
        report.append("ANALYST MODE:")
        report.append("Primary risk score is not used for final disposition in this mode.")
        report.append("Use sender/URL/attachment/header artifacts below to make the final analyst decision.")

        analyst_package = analysis_results.get('analyst_decision_support', {})
        if analyst_package:
            report.append("\n" + "=" * 60)
            report.append("ANALYST DECISION SUPPORT:")
            report.append(
                f"Analyst Decision Required: {'YES' if analyst_package.get('analyst_decision_required') else 'NO'} "
                f"(confidence {analyst_package.get('confidence', 'medium').upper()} - {analyst_package.get('confidence_score', 0)}/100)"
            )
            evidence = analyst_package.get('evidence_snapshot', {})
            report.append(
                "Evidence Snapshot: "
                f"sender_domain={evidence.get('sender_domain', 'unknown')}, "
                f"urls={evidence.get('urls_detected', 0)}, "
                f"attachments={evidence.get('attachments_detected', 0)}, "
                f"vt_malicious_total={evidence.get('vt_malicious_total', 0)}"
            )

            blocking_indicators = analyst_package.get('blocking_indicators', [])
            if blocking_indicators:
                report.append("Blocking Indicators:")
                for item in blocking_indicators:
                    report.append(f"- {item}")

            report.append("Decision Actions:")
            for action in analyst_package.get('decision_actions', []):
                report.append(f"- {action}")

        if analysis_results.get('analyst_review'):
            ar = analysis_results['analyst_review']
            report.append("\n" + "=" * 60)
            report.append("ANALYST REVIEW:")
            if ar.get('decision'):
                report.append(f"Decision: {ar['decision'].upper()}")
            if ar.get('applied_override'):
                report.append(f"Applied Override: {ar['applied_override'].upper()}")
            if ar.get('notes'):
                report.append(f"Notes: {ar['notes']}")

        if analysis_results.get('llama_summary'):
            report.append("\n" + "=" * 60)
            report.append("LLAMA 3.1 8B SUMMARY:")
            report.append(analysis_results['llama_summary'])
        
        report.append("=" * 60)
        
        return "\n".join(report)


def main():
    """Example usage of the PhishingAnalyzer"""
    analyzer = PhishingAnalyzer()
    
    # Example 1: Suspicious email
    suspicious_email = {
        'sender': 'support@paypa1.com',
        'subject': 'URGENT: Verify Your Account Now!!!',
        'body': '''
        Dear User,
        
        We have detected unusual activity on your account. 
        Click here immediately to verify your account and secure it.
        
        Please enter your password and credit card information to confirm your identity.
        
        Click: http://verify-paypal.com/update
        
        Regards,
        PayPal Security Team
        ''',
        'attachments': ['document.pdf.exe']
    }
    
    print("Analyzing suspicious email...")
    results = analyzer.analyze_email(suspicious_email)
    print(analyzer.generate_report(results))
    print("\n\n")
    
    # Example 2: Legitimate-looking email
    legitimate_email = {
        'sender': 'noreply@company.com',
        'subject': 'Meeting Scheduled for Tomorrow',
        'body': '''
        Hello John,
        
        Your meeting with the marketing team has been scheduled for tomorrow at 2 PM.
        
        Location: Conference Room B
        Attendees: John, Sarah, Mike
        
        Please let me know if you have any questions.
        
        Best regards,
        Company Admin
        ''',
        'attachments': []
    }
    
    print("Analyzing legitimate email...")
    results = analyzer.analyze_email(legitimate_email)
    print(analyzer.generate_report(results))


if __name__ == '__main__':
    main()
