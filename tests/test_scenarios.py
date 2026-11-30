"""Synthetic regression scenarios, not a detection benchmark."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from email.message import EmailMessage
from unittest.mock import patch
from security.email_parser import parse_eml, parse_text
from security.triage import triage
from security.content_analysis import analyze_content

ROOT = Path(__file__).resolve().parents[1]

def message(body='Notification', sender='notice@example.com', reply=None, html=None, attachment=None, auth=None):
    m = EmailMessage()
    m['From'] = sender
    m['Subject'] = 'Synthetic test'
    if reply: m['Reply-To'] = reply
    if auth: m['Authentication-Results'] = auth
    m.set_content(body)
    if html: m.add_alternative(html, subtype='html')
    if attachment: m.add_attachment(b'harmless test bytes', maintype='application', subtype='octet-stream', filename=attachment)
    return parse_eml(m.as_bytes())

class Scenarios(unittest.TestCase):
    def report(self, **kwargs): return triage(message(**kwargs), False)
    def codes(self, r): return {f['code'] for f in r['findings']}
    def test_bank(self): self.assertEqual(self.report(body='Statement available in your app.')['assessment'], 'INSUFFICIENT_EVIDENCE')
    def test_university(self): self.assertEqual(self.report(body='Class schedule updated https://portal.example.com/schedule')['assessment'], 'INSUFFICIENT_EVIDENCE')
    def test_delivery(self): self.assertEqual(self.report(body='Parcel dispatched https://tracking.example.com/123')['assessment'], 'INSUFFICIENT_EVIDENCE')
    def test_receipt(self): self.assertEqual(self.report(attachment='receipt.pdf')['assessment'], 'INSUFFICIENT_EVIDENCE')
    def test_same_org_reply(self): self.assertNotIn('reply_domain_mismatch', self.codes(self.report(reply='help@support.example.com')))
    def test_identity_link_corroboration(self):
        r=self.report(sender='"example.com" <notice@other.net>', html='<a href="https://other.net">https://example.com</a>')
        self.assertEqual(r['assessment'], 'HIGH_CONCERN')
    def test_double_extension(self): self.assertEqual(self.report(attachment='receipt.pdf.exe')['assessment'], 'HIGH_CONCERN')
    def test_macro(self): self.assertIn('macro_capable_attachment', self.codes(self.report(attachment='receipt.docm')))
    def test_executable(self): self.assertIn('executable_attachment', self.codes(self.report(attachment='test.exe')))
    def test_unsafe_scheme(self): self.assertEqual(self.report(html='<a href="file:///example">Document</a>')['assessment'], 'HIGH_CONCERN')
    def test_auth_pass_unverified(self):
        r=self.report(auth='mx.example.com; spf=pass; dkim=pass; dmarc=pass')
        self.assertFalse(r['sender']['authentication_verified']); self.assertEqual(r['sender']['reported_authentication']['spf'], ['pass'])
    def test_auth_fail_reported(self): self.assertEqual(self.report(auth='mx.example.com; dmarc=fail')['sender']['reported_authentication']['dmarc'], ['fail'])
    def test_auth_does_not_override(self): self.assertEqual(self.report(auth='mx.example.com; dmarc=pass', attachment='test.exe')['assessment'], 'REVIEW_REQUIRED')
    def test_missing_auth(self): self.assertEqual(self.report()['sender']['reported_authentication']['dkim'], ['unknown'])
    def test_privacy_credentials(self):
        r=self.report(body='https://secretuser:secretpass@example.com/privatepath?token=secretvalue#secretfragment')
        for secret in ('secretuser','secretpass','privatepath','secretvalue','secretfragment'): self.assertNotIn(secret,json.dumps(r))
    def test_duplicate_destinations(self):
        r=self.report(body='https://example.com/a https://example.com/a')
        self.assertEqual(r['urls']['occurrences'],2); self.assertEqual(r['urls']['unique_destinations'],1)
    def test_distinct_redacted_paths(self): self.assertEqual(self.report(body='https://example.com/a https://example.com/b')['urls']['unique_destinations'],2)
    def test_ml_disabled(self): self.assertEqual(self.report()['content_analysis']['status'],'disabled')
    def test_ml_disagreement(self):
        e=message(body='https://192.0.2.1/')
        with patch('security.triage.analyze_content',return_value={'status':'ok','agreement':'disagree'}): self.assertEqual(triage(e)['assessment'],triage(e,False)['assessment'])
    def test_missing_model_files(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/'python/config'; p.mkdir(parents=True)
            spec={'name':'missing','path':'missing.joblib','input':'body','score_type':'probability_estimate','threshold':.55}
            (p/'model_config.json').write_text(json.dumps({'primary_model':spec,'secondary_model':spec}))
            self.assertEqual(analyze_content(message(),root)['status'],'unavailable')
    def test_malformed_multipart(self):
        e=parse_eml(b'Content-Type: multipart/mixed; boundary="missing"\n\nNo boundary')
        self.assertTrue(e['warnings'])
    def cli(self,*args,body=''):
        env=dict(os.environ,PYTHONPATH=str(ROOT/'python'))
        p=subprocess.run([sys.executable,'-m','security.triage',*args],input=body,text=True,capture_output=True,env=env,cwd=ROOT,timeout=30)
        return p.returncode,json.loads(p.stdout)
    def test_cli_empty(self):
        code,r=self.cli('--text','--no-ml'); self.assertNotEqual(code,0); self.assertEqual(r['error'],'input_error')
    def test_cli_missing_file(self):
        with tempfile.TemporaryDirectory() as d:
            code,r=self.cli('--eml',str(Path(d)/'missing.eml'),'--no-ml'); self.assertNotEqual(code,0); self.assertEqual(r['error'],'input_error')
    def test_cli_unicode(self):
        code,r=self.cli('--text','--no-ml',body='Votre reçu est disponible.'); self.assertEqual(code,0); self.assertEqual(r['schema_version'],3)
    def test_cli_eml(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'sample email.eml'; p.write_bytes(b'From: notice@example.com\nSubject: Test\n\nNotification')
            code,r=self.cli('--eml',str(p),'--no-ml'); self.assertEqual(code,0); self.assertEqual(r['format'],'eml')
