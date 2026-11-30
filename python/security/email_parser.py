from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
import hashlib
import re

MAX_BYTES = 20 * 1024 * 1024
URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.I)

class HTMLExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links = [], []
        self.anchor = None
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style'):
            self.hidden += 1
        if tag == 'a':
            self.anchor = {'url': dict(attrs).get('href') or '', 'display': ''}

    def handle_endtag(self, tag):
        if tag in ('script', 'style'):
            self.hidden = max(0, self.hidden - 1)
        if tag == 'a' and self.anchor is not None:
            self.links.append(self.anchor)
            self.anchor = None

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)
            if self.anchor is not None:
                self.anchor['display'] += data


def parse_text(text, subject=''):
    if len(text.encode('utf-8')) > MAX_BYTES:
        raise ValueError('Text exceeds 20 MiB limit')
    return {'subject': subject, 'body': text, 'from': [], 'reply_to': [],
            'authentication': [], 'links': [{'url': u.rstrip('.,;)'), 'display': ''} for u in URL_PATTERN.findall(text)],
            'attachments': [], 'format': 'text', 'warnings': []}


def parse_eml(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError('Email exceeds 20 MiB limit')
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    result = parse_text('', str(msg.get('Subject', '')))
    result['format'] = 'eml'
    for header, key in [('From', 'from'), ('Reply-To', 'reply_to')]:
        result[key] = [{'name': n, 'address': a} for n, a in getaddresses([str(v) for v in msg.get_all(header, [])]) if a]
    result['authentication'] = [str(v) for v in msg.get_all('Authentication-Results', [])]
    bodies = []
    def visit(part):
        filename = part.get_filename()
        kind = part.get_content_type()
        if filename or part.get_content_disposition() == 'attachment' or kind == 'message/rfc822':
            payload = part.get_payload(decode=True)
            result['attachments'].append({'filename': filename or '(unnamed)', 'mime_type': kind,
                'size': len(payload) if payload is not None else None,
                'sha256': hashlib.sha256(payload).hexdigest() if payload is not None else None})
            return
        if part.is_multipart():
            for child in part.iter_parts():
                visit(child)
        elif kind in ('text/plain', 'text/html'):
            payload = part.get_payload(decode=True) or b''
            try:
                text = payload.decode(part.get_content_charset() or 'utf-8', errors='replace')
            except LookupError:
                text = payload.decode('utf-8', errors='replace')
                result['warnings'].append('Unknown character encoding')
            if kind == 'text/html':
                parser = HTMLExtractor()
                parser.feed(text)
                parser.close()
                result['links'].extend(parser.links)
                text = ' '.join(parser.text)
            bodies.append(text)
            result['links'].extend(parse_text(text)['links'])
    visit(msg)
    result['body'] = '\n'.join(dict.fromkeys(bodies))
    result['warnings'].extend(type(d).__name__ for p in msg.walk() for d in p.defects)
    return result


def load_eml(path):
    with Path(path).open('rb') as file:
        return parse_eml(file.read(MAX_BYTES + 1))
