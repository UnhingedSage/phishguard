import re
from .domains import organization, resembles


def finding(code, severity, detail):
    return {'code': code, 'severity': severity, 'detail': detail}


def domain(address):
    return address.rpartition('@')[2].lower().rstrip('.') if '@' in address else ''


def analyze_sender(email):
    findings = []
    senders = {domain(x['address']) for x in email['from']} - {''}
    replies = {domain(x['address']) for x in email['reply_to']} - {''}
    sender_orgs = {organization(d) for d in senders} - {''}
    reply_orgs = {organization(d) for d in replies} - {''}
    if sender_orgs and reply_orgs and sender_orgs.isdisjoint(reply_orgs):
        findings.append(finding('reply_domain_mismatch', 'info', 'From and Reply-To domains differ; legitimate services can also do this.'))
    if len(email['from']) > 1:
        findings.append(finding('multiple_from', 'review', 'Multiple From addresses present.'))
    if any(resembles(a, b) for a in senders for b in replies):
        findings.append(finding('similar_reply_domain', 'review', 'Sender and reply domains are distinct but have similar names.'))
    for entry in email['from']:
        # Only explicit domain claims, not guesses about arbitrary brand names.
        claims = re.findall(r'(?<![\w@])(?:[a-z0-9-]+\.)+[a-z]{2,63}\b', entry['name'], re.I)
        if any(organization(c) != organization(domain(entry['address'])) for c in claims):
            findings.append(finding('display_name_domain_mismatch', 'review', 'Display name claims a different domain from the sender address.'))
    authentication = {}
    for method in ('spf', 'dkim', 'dmarc'):
        values = sorted(set(re.findall(r'\b' + method + r'\s*=\s*([a-z]+)', ' '.join(email['authentication']), re.I)))
        authentication[method] = [v.lower() for v in values] or ['unknown']
    # Imported headers are untrusted claims, not verified authentication.
    return {'sender_domains': sorted(senders), 'reply_domains': sorted(replies),
            'sender_organizations': sorted(sender_orgs), 'reply_organizations': sorted(reply_orgs),
            'reported_authentication': authentication, 'authentication_verified': False, 'findings': findings}
