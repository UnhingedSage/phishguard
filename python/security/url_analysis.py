from urllib.parse import urlsplit
import ipaddress
from .sender_analysis import finding

SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'ow.ly'}


def host(url):
    try:
        return (urlsplit(url).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''


def analyze_urls(email):
    findings, links = [], []
    seen = set()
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
        links.append({'url': url, 'display': display, 'host': destination})
        if parsed.scheme.lower() not in ('http', 'https'):
            if parsed.scheme.lower() in ('javascript', 'data', 'file'):
                findings.append(finding('unusual_link_scheme', 'review', 'Link uses a potentially unsafe scheme.'))
            continue
        if not destination:
            findings.append(finding('missing_url_host', 'review', 'HTTP link has no parseable host.'))
            continue
        shown = host(display) if display.lower().startswith(('http://', 'https://')) else ''
        if shown and shown != destination:
            findings.append(finding('display_destination_mismatch', 'review', f'Displayed host {shown} differs from destination {destination}.'))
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
    return {'links': links, 'findings': findings}
