"""
Command-line interface for Phishing Email Analyzer : artifact first decision support
"""

import json
import argparse
from pathlib import Path
from phish_analyzer import PhishingAnalyzer


def load_email_from_file(filepath: str) -> dict:
    """Load email data from a JSON file"""
    try:
        with open(filepath, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"Error: File '{filepath}' not found.")
        return None
    except json.JSONDecodeError:
        print(f"Error: Invalid JSON format in '{filepath}'.")
        return None


def save_report(report: str, output_file: str = None):
    """Save report to a file or print to console"""
    if output_file:
        try:
            with open(output_file, 'w') as f:
                f.write(report)
            print(f"\n✓ Report saved to: {output_file}")
        except IOError as e:
            print(f"Error saving report: {e}")
    else:
        print(report)


def analyze_email_interactive():
    """Interactive mode for analyzing email"""
    print("\n" + "=" * 60)
    print("PHISHING EMAIL ANALYZER - INTERACTIVE MODE")
    print("=" * 60)
    print("\nEnter email details (press Enter to skip optional fields):\n")
    
    email_data = {}
    
    # Get sender
    while True:
        sender = input("Sender email address: ").strip()
        if sender:
            email_data['sender'] = sender
            break
        print("Sender email is required. Please try again.")
    
    # Get subject
    subject = input("Email subject: ").strip()
    email_data['subject'] = subject if subject else "No subject"
    
    # Get body
    print("\nEmail body (enter your text, then press Enter twice when done):")
    lines = []
    while True:
        line = input()
        if line == "":
            if lines and lines[-1] == "":
                break
            lines.append(line)
        else:
            lines.append(line)
    
    email_data['body'] = "\n".join(lines[:-1]) if lines else ""
    
    # Get attachments
    attachments_input = input("\nAttachment filenames (comma-separated, optional): ").strip()
    if attachments_input:
        email_data['attachments'] = [att.strip() for att in attachments_input.split(',')]
    else:
        email_data['attachments'] = []
    
    # Get attachment file paths (optional)
    attachment_paths_input = input("\nAttachment file paths (optional, format: name=path, name2=path2): ").strip()
    if attachment_paths_input:
        attachment_paths = {}
        for mapping in attachment_paths_input.split(','):
            if '=' in mapping:
                name, path = mapping.split('=', 1)
                attachment_paths[name.strip()] = path.strip()
        email_data['attachment_paths'] = attachment_paths
    
    # Get email headers (optional)
    print("\nEmail headers (optional):")
    print("Format: header_name=header_value, separate multiple with commas")
    print("Common headers: from, to, subject, date, authentication-results, received-spf, dkim-signature")
    headers_input = input("Headers (optional): ").strip()
    if headers_input:
        headers = {}
        for header_item in headers_input.split(','):
            if '=' in header_item:
                key, value = header_item.split('=', 1)
                headers[key.strip()] = value.strip()
        email_data['headers'] = headers
    
    return email_data


def main():
    parser = argparse.ArgumentParser(
        description='Analyze emails for phishing characteristics',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python cli.py --file email.json
  python cli.py --file email.json --output report.txt
  python cli.py --interactive
  python cli.py --example
  python cli.py --interactive --with-services  # Use Ollama & Browserless
        '''
    )
    
    parser.add_argument(
        '--file',
        help='Path to JSON file containing email data'
    )
    parser.add_argument(
        '--output',
        help='Save report to file (default: print to console)'
    )
    parser.add_argument(
        '--interactive', '-i',
        action='store_true',
        help='Interactive mode - enter email details manually'
    )
    parser.add_argument(
        '--example', '-e',
        action='store_true',
        help='Run with example emails'
    )
    parser.add_argument(
        '--json-output', '-j',
        action='store_true',
        help='Output results as JSON format'
    )
    parser.add_argument(
        '--with-services',
        action='store_true',
        help='Enable external services (Ollama, Browserless.io) for enhanced analysis'
    )
    
    args = parser.parse_args()
    
    # Initialize analyzer with or without external services
    analyzer = PhishingAnalyzer(use_external_services=args.with_services)
    
    # Handle different input modes
    if args.example:
        # Run examples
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
        
        print("\n" + "=" * 60)
        print("EXAMPLE 1: Suspicious Email")
        print("=" * 60)
        results = analyzer.analyze_email(suspicious_email)
        if args.json_output:
            print(json.dumps(results, indent=2))
        else:
            print(analyzer.generate_report(results))
        
        print("\n\n")
        print("=" * 60)
        print("EXAMPLE 2: Legitimate Email")
        print("=" * 60)
        results = analyzer.analyze_email(legitimate_email)
        if args.json_output:
            print(json.dumps(results, indent=2))
        else:
            print(analyzer.generate_report(results))
    
    elif args.interactive:
        email_data = analyze_email_interactive()
        results = analyzer.analyze_email(email_data)
        
        if args.json_output:
            report = json.dumps(results, indent=2)
        else:
            report = analyzer.generate_report(results)
        
        save_report(report, args.output)
    
    elif args.file:
        email_data = load_email_from_file(args.file)
        if email_data:
            results = analyzer.analyze_email(email_data)
            
            if args.json_output:
                report = json.dumps(results, indent=2)
            else:
                report = analyzer.generate_report(results)
            
            save_report(report, args.output)
    
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
