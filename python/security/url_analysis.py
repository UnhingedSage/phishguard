from urllib.parse import urlsplit
import ipaddress
from .sender_analysis import finding, domain
from .domains import organization, resembles
from collections import Counter

SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'ow.ly'}


def host(url):
    try:
        return (urlsplit(url).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''


def analyze_urls(email):
    findings, links = [], []
    seen = set()
    counts = Counter(link['url'] for link in email['links'])
    sender_domains = {domain(x['address']) for x in email['from']} - {''}
    for link in email['links']:
        url, display = link['url'], link['display'].strip()
        if (url, display) in seen:
            continue
        seen.add((url, display))
        try:
            parsed = urlsplit(url)
            destination = host(url)
        except ValueError:
            findings.append(finding('malformed_url', 'review', 'Malformed URL encountered.'))
            continue
        # Never export paths, query values, fragments, credentials or anchor text.
        links.append({'url': f'{parsed.scheme}://{destination}' if destination else '[redacted]',
                      'display': '[present]' if display else '', 'host': destination,
                      'organization': organization(destination),
                      'has_query': bool(parsed.query), 'has_fragment': bool(parsed.fragment)})
        if parsed.scheme.lower() not in ('http', 'https'):
            if parsed.scheme.lower() in ('javascript', 'data', 'file'):
                findings.append(finding('unusual_link_scheme', 'review', 'Link uses a potentially unsafe scheme.'))
            continue
        if not destination:
            findings.append(finding('missing_url_host', 'review', 'HTTP link has no parseable host.'))
            continue
        shown = host(display) if display.lower().startswith(('http://', 'https://')) else ''
        if shown and organization(shown) != organization(destination):
            findings.append(finding('display_destination_mismatch', 'review', f'Displayed host {shown} differs from destination {destination}.'))
        if any(resembles(d, destination) for d in sender_domains):
            findings.append(finding('similar_link_domain', 'review', 'Link domain resembles but differs from sender organization.'))
        try:
            ipaddress.ip_address(destination)
            findings.append(finding('ip_url', 'review', 'Link uses an IP address instead of a domain.'))
        except ValueError:
            pass
        if parsed.username is not None:
            findings.append(finding('url_userinfo', 'review', 'URL contains user information before the host.'))
        if destination in SHORTENERS:
            findings.append(finding('shortened_url', 'info', 'Shortened URL; final destination not resolved.'))
        if any(p.startswith('xn--') for p in destination.split('.')) or not destination.isascii():
            findings.append(finding('internationalized_domain', 'info', 'Internationalized domain; not inherently malicious.'))
    # Consolidate repeated destinations without exporting the original URL.
    unique = {}
    for link in links:
        key = tuple(link.items())
        unique[key] = link
    return {'links': list(unique.values()), 'findings': list({tuple(f.items()): f for f in findings}.values()),
            'occurrences': sum(counts.values()), 'unique_destinations': len(counts),
            'unique_hosts': sorted({l['host'] for l in links if l['host']}),
            'unique_organizations': sorted({l['organization'] for l in links if l['organization']})}
