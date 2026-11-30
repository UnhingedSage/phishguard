import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from security.risk import assess
from security.content_analysis import analyze_content

class RiskTests(unittest.TestCase):
    def check(self, codes, expected):
        report = {'findings': [{'code': c, 'severity': s} for c,s in codes]}
        self.assertEqual(assess(report)[0], expected)
    def test_empty(self):
        self.check([], 'INSUFFICIENT_EVIDENCE')
    def test_info(self):
        self.check([('reply_domain_mismatch','info')], 'INSUFFICIENT_EVIDENCE')
    def test_single(self):
        self.check([('ip_url','review')], 'REVIEW_REQUIRED')
    def test_duplicate(self):
        self.check([('ip_url','review')]*10, 'REVIEW_REQUIRED')
    def test_strong(self):
        self.check([('deceptive_double_extension','review')], 'HIGH_CONCERN')
    def test_corroboration(self):
        self.check([('display_name_domain_mismatch','review'),('display_destination_mismatch','review')], 'HIGH_CONCERN')
    def test_missing_config(self):
        with TemporaryDirectory() as d:
            self.assertEqual(analyze_content({'body':'test','subject':''}, Path(d))['status'], 'unavailable')
