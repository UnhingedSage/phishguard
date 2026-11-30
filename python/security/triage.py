"""Integrated CLI, preserving the original analyzer for baseline comparisons."""
import argparse
import json
import sys
from .analyzer import analyze
from .email_parser import load_eml, parse_text, MAX_BYTES
from .risk import assess
from .content_analysis import analyze_content

def triage(email, include_ml=True):
    report = analyze(email)
    report['schema_version'] = 3
    report['assessment'], report['assessment_reason'] = assess(report)
    report['content_analysis'] = analyze_content(email) if include_ml else {'status': 'disabled'}
    report['recommendation'] = ('Verify sender independently before opening links or attachments.'
                                if report['assessment'] != 'INSUFFICIENT_EVIDENCE' else
                                'No safety guarantee; verify unexpected requests independently.')
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--eml')
    group.add_argument('--text', action='store_true')
    parser.add_argument('--no-ml', action='store_true')
    args = parser.parse_args()
    try:
        email = load_eml(args.eml) if args.eml else parse_text(sys.stdin.read(MAX_BYTES + 1))
        if not email['body'].strip() and not email['attachments'] and not email['links']:
            raise ValueError('Empty input')
        print(json.dumps(triage(email, not args.no_ml), ensure_ascii=True, indent=2, allow_nan=False))
    except (OSError, ValueError, UnicodeError, RecursionError):
        print(json.dumps({'schema_version': 3, 'error': 'input_error', 'message': 'Unable to analyze input; check file and size.'}))
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
