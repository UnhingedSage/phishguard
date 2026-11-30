import re


def finding(code, severity, detail):
    return {'code': code, 'severity': severity, 'detail': detail}


def domain(address):
    return address.rpartition('@')[2].lower().rstrip('.') if '@' in address else ''


def analyze_sender(email):
    findings = []
    senders = {domain(x['address']) for x in email['from']} - {''}
    replies = {domain(x['address']) for x in email['reply_to']} - {''}
    if senders and replies and senders.isdisjoint(replies):
        findings.append(finding('reply_domain_mismatch', 'review', 'From and Reply-To domains differ; legitimate services can also do this.'))
    if len(email['from']) > 1:
        findings.append(finding('multiple_from', 'review', 'Multiple From addresses present.'))
    authentication = {}
    for method in ('spf', 'dkim', 'dmarc'):
        values = sorted(set(re.findall(r'\b' + method + r'\s*=\s*([a-z]+)', ' '.join(email['authentication']), re.I)))
        authentication[method] = [v.lower() for v in values] or ['unknown']
    # Imported headers are untrusted claims, not verified authentication.
    return {'sender_domains': sorted(senders), 'reply_domains': sorted(replies),
            'reported_authentication': authentication, 'authentication_verified': False, 'findings': findings}
