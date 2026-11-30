import argparse
import json
import sys
from .email_parser import load_eml, parse_text
from .sender_analysis import analyze_sender
from .url_analysis import analyze_urls
from .attachment_analysis import analyze_attachments


def analyze(email):
    sender = analyze_sender(email)
    urls = analyze_urls(email)
    attachments = analyze_attachments(email)
    findings = sender['findings'] + urls['findings'] + attachments['findings']
    return {'schema_version': 2, 'subject': email['subject'], 'format': email['format'],
            'assessment': 'REVIEW_REQUIRED' if any(f['severity'] == 'review' for f in findings) else 'INSUFFICIENT_EVIDENCE',
            'sender': sender, 'urls': urls, 'attachments': attachments, 'findings': findings,
            'warnings': email['warnings'], 'limitations': ['Offline checks only; no reputation or verified authentication.', 'No finding does not establish safety.', ] + (['Text-only input lacks sender and attachment evidence.'] if email['format'] == 'text' else [])}


def main():
    parser = argparse.ArgumentParser(description='Offline email evidence analyzer')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--eml')
    group.add_argument('--text', action='store_true', help='Read plain text from stdin')
    args = parser.parse_args()
    try:
        email = load_eml(args.eml) if args.eml else parse_text(sys.stdin.read(20 * 1024 * 1024 + 1))
        if not email['body'].strip() and not email['attachments'] and not email['links']:
            raise ValueError('Empty message')
        print(json.dumps(analyze(email), indent=2, ensure_ascii=True))
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        print(json.dumps({'schema_version': 2, 'error': type(exc).__name__,
                          'message': 'Unable to read or parse input. Check file, format and size.'}))
        sys.exit(1)

if __name__ == '__main__':
    main()
