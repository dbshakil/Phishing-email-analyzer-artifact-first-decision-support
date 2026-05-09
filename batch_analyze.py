"""
Batch testing script for analyzing multiple emails
"""

import json
from pathlib import Path
from phish_analyzer import PhishingAnalyzer


def batch_analyze(json_file: str):
    """Analyze multiple emails from a JSON file"""
    
    try:
        with open(json_file, 'r') as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"Error: File '{json_file}' not found.")
        return
    except json.JSONDecodeError:
        print(f"Error: Invalid JSON format in '{json_file}'.")
        return
    
    analyzer = PhishingAnalyzer()
    
    if 'test_emails' not in data:
        print("Error: JSON file must contain 'test_emails' array.")
        return
    
    emails = data['test_emails']
    print(f"\n{'='*70}")
    print(f"BATCH PHISHING EMAIL ANALYSIS")
    print(f"Total emails to analyze: {len(emails)}")
    print(f"{'='*70}\n")
    
    # Track statistics
    risk_counts = {
        'CRITICAL': 0,
        'HIGH': 0,
        'MEDIUM': 0,
        'LOW': 0,
        'VERY LOW': 0
    }
    
    results = []
    
    for i, test_email in enumerate(emails, 1):
        name = test_email.get('name', f'Email {i}')
        email_data = test_email.get('email', {})
        
        print(f"[{i}/{len(emails)}] Analyzing: {name}")
        print("-" * 70)
        
        analysis = analyzer.analyze_email(email_data)
        risk_level = analysis['risk_level']
        risk_score = analysis['overall_risk_score']
        
        risk_counts[risk_level] += 1
        
        # Store results
        results.append({
            'name': name,
            'risk_score': risk_score,
            'risk_level': risk_level,
            'sender': email_data.get('sender', 'Unknown'),
            'subject': email_data.get('subject', 'No subject')
        })
        
        # Print compact summary
        print(f"Risk Level: {risk_level}")
        print(f"Risk Score: {risk_score}/100")
        print(f"Sender: {email_data.get('sender', 'Unknown')}")
        print(f"Subject: {email_data.get('subject', 'No subject')}")
        
        # Show top issues
        top_issues = []
        for component in ['sender', 'subject', 'body', 'urls', 'attachments']:
            if component in analysis['analyses']:
                component_data = analysis['analyses'][component]
                if 'issues' in component_data and component_data['issues']:
                    for issue in component_data['issues'][:2]:  # Top 2 issues
                        if issue not in ['Sender appears legitimate', 'Subject line appears safe', 
                                        'Body content appears safe', 'No URLs found', 'No attachments detected']:
                            top_issues.append(f"  {component}: {issue}")
        
        if top_issues:
            print("Top Issues:")
            for issue in top_issues[:3]:
                print(issue)
        
        print()
    
    # Print summary statistics
    print(f"\n{'='*70}")
    print("SUMMARY STATISTICS")
    print(f"{'='*70}")
    
    for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'VERY LOW']:
        count = risk_counts[level]
        percentage = (count / len(emails)) * 100 if emails else 0
        print(f"{level:12} : {count:2} emails ({percentage:5.1f}%)")
    
    # Show results sorted by risk
    print(f"\n{'='*70}")
    print("RESULTS SORTED BY RISK SCORE")
    print(f"{'='*70}\n")
    
    results.sort(key=lambda x: x['risk_score'], reverse=True)
    
    print(f"{'Score':>5} | {'Level':>11} | {'Name':<40}")
    print("-" * 70)
    
    for result in results:
        print(f"{result['risk_score']:>5} | {result['risk_level']:>11} | {result['name']:<40}")
    
    print(f"\n{'='*70}")
    print("Analysis complete!")


if __name__ == '__main__':
    import sys
    
    if len(sys.argv) > 1:
        json_file = sys.argv[1]
    else:
        json_file = 'test_data.json'
    
    batch_analyze(json_file)
