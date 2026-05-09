"""
Email header analysis for DKIM, SPF, DMARC validation
"""

import re
from typing import Dict, List


class HeaderAnalyzer:
    """Analyze email headers for authentication and spoofing"""
    
    def __init__(self):
        self.suspicious_headers = [
            'x-originating-ip',
            'x-mailer',
            'x-priority',
            'x-msmail-priority'
        ]

    def _extract_auth_result(self, auth_results: str, mechanism: str) -> str:
        """Extract exact mechanism result from Authentication-Results."""
        if not auth_results:
            return None

        match = re.search(rf'\b{mechanism}\s*=\s*([a-z]+)', auth_results.lower())
        if match:
            return match.group(1)
        return None

    def _count_received_headers(self, headers: Dict[str, str]) -> int:
        """Count Received hops, including merged multi-value dictionaries."""
        count = 0
        for key, value in headers.items():
            if key.lower() != 'received':
                continue

            if not value:
                continue

            # When duplicate headers are merged into one string, each hop usually
            # starts with "from" on a new line.
            value_count = len(re.findall(r'(?im)^\s*from\s+', str(value)))
            if value_count == 0:
                value_count = 1
            count += value_count

        return count
    
    def analyze_headers(self, headers: Dict[str, str]) -> Dict:
        """
        Analyze email headers for authentication and security issues
        
        Args:
            headers: Dictionary of email headers
        
        Returns:
            Analysis results with risk assessment
        """
        analysis = {
            'headers_found': len(headers),
            'issues': [],
            'risk_score': 0,
            'authentication': {
                'spf': None,
                'dkim': None,
                'dmarc': None,
                'dkim_signed': False,
                'spf_pass': False,
                'dmarc_pass': False
            }
        }
        
        if not headers:
            analysis['issues'].append('No headers provided')
            analysis['risk_score'] = 20
            return analysis
        
        # Analyze SPF
        spf_result = self._analyze_spf(headers)
        analysis['authentication']['spf'] = spf_result['status']
        analysis['authentication']['spf_pass'] = spf_result['pass']
        if not spf_result['pass']:
            analysis['issues'].append(spf_result['issue'])
            analysis['risk_score'] += 20
        
        # Analyze DKIM
        dkim_result = self._analyze_dkim(headers)
        analysis['authentication']['dkim'] = dkim_result['status']
        analysis['authentication']['dkim_signed'] = dkim_result['signed']
        if not dkim_result['signed']:
            analysis['issues'].append(dkim_result['issue'])
            analysis['risk_score'] += 15
        
        # Analyze DMARC
        dmarc_result = self._analyze_dmarc(headers)
        analysis['authentication']['dmarc'] = dmarc_result['status']
        analysis['authentication']['dmarc_pass'] = dmarc_result['pass']
        if not dmarc_result['pass']:
            analysis['issues'].append(dmarc_result['issue'])
            analysis['risk_score'] += 20
        
        # Check for suspicious headers
        for header_name in headers.keys():
            if header_name.lower() in self.suspicious_headers:
                analysis['issues'].append(f'Suspicious header found: {header_name}')
                analysis['risk_score'] += 10
        
        # Check for header forgery indicators
        received_count = self._count_received_headers(headers)
        if received_count < 2:
            analysis['issues'].append('Missing Received headers - possible spoofing')
            analysis['risk_score'] += 15
        
        # Check for mismatched From and Return-Path
        from_header = headers.get('from', headers.get('From', ''))
        return_path = headers.get('return-path', headers.get('Return-Path', ''))
        
        if from_header and return_path:
            from_domain = self._extract_domain(from_header)
            return_domain = self._extract_domain(return_path)
            
            if from_domain and return_domain and from_domain != return_domain:
                analysis['issues'].append(f'From domain ({from_domain}) differs from Return-Path domain ({return_domain})')
                analysis['risk_score'] += 25
        
        # Check for suspicious reply-to address
        reply_to = headers.get('reply-to', headers.get('Reply-To', ''))
        if reply_to and from_header:
            reply_domain = self._extract_domain(reply_to)
            from_domain = self._extract_domain(from_header)
            
            if reply_domain and from_domain and reply_domain != from_domain:
                analysis['issues'].append(f'Reply-To domain ({reply_domain}) differs from From domain ({from_domain})')
                analysis['risk_score'] += 20

        # Respect provider spam confidence when present (e.g., Microsoft SCL).
        scl_value = headers.get('x-ms-exchange-organization-scl', '')
        try:
            scl_score = int(str(scl_value).strip())
            if scl_score >= 8:
                analysis['issues'].append(f'High provider spam confidence (SCL={scl_score})')
                analysis['risk_score'] += 20
            elif scl_score >= 5:
                analysis['issues'].append(f'Elevated provider spam confidence (SCL={scl_score})')
                analysis['risk_score'] += 10
        except (TypeError, ValueError):
            pass

        # Some campaigns include very large duplicated Content-Length values.
        content_length = headers.get('content-length', '')
        if content_length:
            values = [v.strip() for v in str(content_length).splitlines() if v.strip()]
            if len(values) > 1:
                analysis['issues'].append('Multiple Content-Length values in headers')
                analysis['risk_score'] += 20
            for value in values:
                if value.isdigit() and int(value) > 5_000_000:
                    analysis['issues'].append('Unusually large Content-Length value detected')
                    analysis['risk_score'] += 15
                    break
        
        if not analysis['issues']:
            analysis['issues'].append('Headers appear authentic')
        
        analysis['risk_score'] = min(analysis['risk_score'], 100)
        return analysis
    
    def _analyze_spf(self, headers: Dict[str, str]) -> Dict:
        """Analyze SPF authentication"""
        result = {
            'status': 'NOT_FOUND',
            'pass': False,
            'issue': 'SPF record not found or not validated'
        }
        
        auth_results = headers.get('authentication-results', '')
        spf_status = self._extract_auth_result(auth_results, 'spf')

        if spf_status == 'pass':
            result['status'] = 'PASS'
            result['pass'] = True
            result['issue'] = None
            return result
        if spf_status == 'fail':
            result['status'] = 'FAIL'
            result['issue'] = 'SPF check failed - possible spoofing'
            return result
        if spf_status == 'softfail':
            result['status'] = 'SOFTFAIL'
            result['issue'] = 'SPF soft fail - authentication uncertain'
            return result
        if spf_status == 'neutral':
            result['status'] = 'NEUTRAL'
            result['issue'] = 'SPF neutral - no authentication check'
            return result
        if spf_status == 'none':
            result['status'] = 'NONE'
            result['issue'] = 'SPF result is none - sender authentication missing'
            return result
        if spf_status == 'temperror':
            result['status'] = 'TEMPERROR'
            result['issue'] = 'SPF temporary DNS/authentication error'
            return result
        if spf_status == 'permerror':
            result['status'] = 'PERMERROR'
            result['issue'] = 'SPF permanent policy error - suspicious sender setup'
            return result

        # Fallback for non-standard SPF-only headers.
        spf_headers = [headers.get('x-spf', ''), headers.get('received-spf', '')]
        for header in spf_headers:
            header_lower = header.lower()
            if re.search(r'\bpass\b', header_lower):
                result['status'] = 'PASS'
                result['pass'] = True
                result['issue'] = None
                return result
            if re.search(r'\bsoftfail\b', header_lower):
                result['status'] = 'SOFTFAIL'
                result['issue'] = 'SPF soft fail - authentication uncertain'
                return result
            if re.search(r'\bfail\b', header_lower):
                result['status'] = 'FAIL'
                result['issue'] = 'SPF check failed - possible spoofing'
                return result
            if re.search(r'\bneutral\b', header_lower):
                result['status'] = 'NEUTRAL'
                result['issue'] = 'SPF neutral - no authentication check'
                return result
            if re.search(r'\btemperror\b', header_lower):
                result['status'] = 'TEMPERROR'
                result['issue'] = 'SPF temporary DNS/authentication error'
                return result
            if re.search(r'\bpermerror\b', header_lower):
                result['status'] = 'PERMERROR'
                result['issue'] = 'SPF permanent policy error - suspicious sender setup'
                return result
        
        return result
    
    def _analyze_dkim(self, headers: Dict[str, str]) -> Dict:
        """Analyze DKIM signature"""
        result = {
            'status': 'NOT_FOUND',
            'signed': False,
            'issue': 'DKIM signature not found'
        }
        
        dkim_signature = headers.get('dkim-signature', headers.get('DKIM-Signature', ''))

        # Check authentication-results first. If it explicitly fails, that should
        # take precedence even if a DKIM-Signature header exists.
        auth_results = headers.get('authentication-results', '')
        dkim_status = self._extract_auth_result(auth_results, 'dkim')

        if dkim_status == 'pass':
            result['status'] = 'PASS'
            result['signed'] = True
            result['issue'] = None
            return result
        elif dkim_status == 'fail':
            result['status'] = 'FAIL'
            result['issue'] = 'DKIM signature verification failed'
            return result
        elif dkim_status == 'none':
            result['status'] = 'NONE'
            result['issue'] = 'DKIM signature not present'
            return result
        elif dkim_status in {'temperror', 'permerror'}:
            result['status'] = dkim_status.upper()
            result['issue'] = 'DKIM verification error'
            return result

        if dkim_signature:
            result['status'] = 'FOUND'
            result['signed'] = True
            result['issue'] = None
            return result
        
        return result
    
    def _analyze_dmarc(self, headers: Dict[str, str]) -> Dict:
        """Analyze DMARC policy"""
        result = {
            'status': 'NOT_FOUND',
            'pass': False,
            'issue': 'DMARC policy not found or not applied'
        }
        
        auth_results = headers.get('authentication-results', '')
        dmarc_status = self._extract_auth_result(auth_results, 'dmarc')

        if dmarc_status == 'pass':
            result['status'] = 'PASS'
            result['pass'] = True
            result['issue'] = None
            return result
        if dmarc_status == 'fail':
            result['status'] = 'FAIL'
            result['issue'] = 'DMARC policy check failed'
            return result
        if dmarc_status == 'none':
            result['status'] = 'NONE'
            result['issue'] = 'No DMARC policy found'
            return result
        if dmarc_status == 'temperror':
            result['status'] = 'TEMPERROR'
            result['issue'] = 'DMARC temporary DNS/authentication error'
            return result
        if dmarc_status == 'permerror':
            result['status'] = 'PERMERROR'
            result['issue'] = 'DMARC permanent policy error'
            return result
        
        return result
    
    def _extract_domain(self, email_str: str) -> str:
        """Extract domain from email string"""
        # Remove angle brackets if present
        email_str = email_str.strip('<>')
        
        # Match email pattern
        match = re.search(r'@([a-zA-Z0-9.-]+)', email_str)
        if match:
            return match.group(1).lower()
        
        return None
