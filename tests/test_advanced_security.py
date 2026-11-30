import unittest
import json
from email.message import EmailMessage
from security.analyzer import analyze
from security.email_parser import parse_eml, parse_text
from security.domains import organization, resembles

class AdvancedTests(unittest.TestCase):
    def test_organizations(self):
        self.assertEqual(organization('mail.example.co.uk'), 'example.co.uk')
        self.assertEqual(organization('payments.interac.ca'), 'interac.ca')
        self.assertNotEqual(organization('a.github.io'), organization('b.github.io'))
    def test_reply_only(self):
        msg = EmailMessage()
        msg['From'] = 'notice@payments.interac.ca'
        msg['Reply-To'] = 'person@gmail.com'
        msg.set_content('Notification')
        r = analyze(parse_eml(msg.as_bytes()))
        self.assertEqual(r['assessment'], 'INSUFFICIENT_EVIDENCE')
        self.assertNotIn('Text-only input lacks sender and attachment evidence.', r['limitations'])
    def test_privacy(self):
        r = analyze(parse_text('https://example.com/privateTOKEN?token=SECRET#PRIVATE https://example.com/privateTOKEN?token=SECRET#PRIVATE'))
        self.assertNotIn('SECRET', json.dumps(r))
        self.assertNotIn('privateTOKEN', json.dumps(r))
        self.assertEqual(r['urls']['occurrences'], 2)
        self.assertEqual(r['urls']['unique_destinations'], 1)
    def test_similarity(self):
        self.assertTrue(resembles('example.com', 'examp1e.com'))
        self.assertFalse(resembles('mail.example.com', 'www.example.com'))
    def test_claim(self):
        msg = EmailMessage()
        msg['From'] = '"example.com" <notice@other.com>'
        msg.set_content('Notification')
        self.assertIn('display_name_domain_mismatch', {f['code'] for f in analyze(parse_eml(msg.as_bytes()))['findings']})
    def test_mime(self):
        msg = EmailMessage()
        msg.set_content('Attachment')
        msg.add_attachment(b'test', maintype='text', subtype='plain', filename='file.pdf')
        self.assertIn('declared_mime_mismatch', {f['code'] for f in analyze(parse_eml(msg.as_bytes()))['findings']})
