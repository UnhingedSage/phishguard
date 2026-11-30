"""Offline organizational domain comparison."""
import ipaddress
import tldextract

extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None,
                                include_psl_private_domains=True)

def organization(host):
    host = host.lower().rstrip('.')
    if not host:
        return ''
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode('idna').decode('ascii')
    except UnicodeError:
        return ''
    return extract(host).top_domain_under_public_suffix or host

def distance(a, b):
    """Levenshtein distance, using one row of storage."""
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        next_row = [i]
        for j, y in enumerate(b, 1):
            next_row.append(min(row[j] + 1, next_row[-1] + 1,
                                row[j-1] + (x != y)))
        row = next_row
    return row[-1]

def resembles(a, b):
    a, b = organization(a), organization(b)
    if not a or not b or a == b:
        return False
    x, y = extract(a).domain, extract(b).domain
    return bool(5 <= len(x) <= 63 and 5 <= len(y) <= 63 and distance(x, y) <= 1)
