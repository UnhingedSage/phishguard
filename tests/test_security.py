import unittest
from email.message import EmailMessage
from security.email_parser import parse_eml, parse_text
from security.analyzer import analyze

class SecurityTests(unittest.TestCase):
    def test_plain_text_unknown(self):
        report = analyze(parse_text('Your statement is ready.'))
        self.assertEqual(report['assessment'], 'INSUFFICIENT_EVIDENCE')
        self.assertEqual(report['sender']['reported_authentication']['spf'], ['unknown'])

    def test_html_mismatch(self):
        msg = EmailMessage()
        msg['From'] = 'Bank <notice@bank.example>'
        msg['Reply-To'] = 'reply@other.example'
        msg['Authentication-Results'] = 'mx.example; spf=pass; dkim=fail'
        msg.set_content('Review statement')
        msg.add_alternative('<a href="https://other.example">https://bank.example</a>', subtype='html')
        report = analyze(parse_eml(msg.as_bytes()))
        codes = {f['code'] for f in report['findings']}
        self.assertIn('display_destination_mismatch', codes)
        self.assertIn('reply_domain_mismatch', codes)
        self.assertFalse(report['sender']['authentication_verified'])
        self.assertEqual(report['sender']['reported_authentication']['dkim'], ['fail'])

    def test_attachment(self):
        msg = EmailMessage()
        msg.set_content('Receipt')
        msg.add_attachment(b'inert test bytes', maintype='application', subtype='octet-stream', filename='receipt.pdf.exe')
        report = analyze(parse_eml(msg.as_bytes()))
        self.assertEqual(report['assessment'], 'REVIEW_REQUIRED')
        self.assertEqual(len(report['attachments']['attachments'][0]['sha256']), 64)

    def test_matching_link(self):
        msg = EmailMessage()
        msg.set_content('<a href="https://bank.example/a">https://bank.example</a>', subtype='html')
        self.assertEqual(analyze(parse_eml(msg.as_bytes()))['findings'], [])

    def test_ip_and_userinfo(self):
        codes = {f['code'] for f in analyze(parse_text('https://bank.example@192.0.2.1/'))['findings']}
        self.assertEqual(codes, {'ip_url', 'url_userinfo'})

    def test_shortener_is_not_verdict(self):
        self.assertEqual(analyze(parse_text('https://bit.ly/example'))['assessment'], 'INSUFFICIENT_EVIDENCE')

    def test_size_limit(self):
        with self.assertRaises(ValueError):
            parse_eml(b'x' * (20 * 1024 * 1024 + 1))

if __name__ == '__main__':
    unittest.main()
