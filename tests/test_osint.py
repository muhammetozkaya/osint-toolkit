import unittest
import os
import shutil
import tempfile
import json
from unittest.mock import patch, MagicMock
from datetime import datetime

# Adjust path to import from src
import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from domain_recon import clean_whois_date
from ip_recon import resolve_host_to_ip
from email_recon import validate_email_format, is_disposable_email
from reporter import generate_json_report, generate_html_report

class TestOSINTToolkit(unittest.TestCase):

    def setUp(self):
        # Create a temporary directory for test reports
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        # Remove the directory after the test
        shutil.rmtree(self.test_dir)

    def test_whois_date_cleaner(self):
        """Test WHOIS date normalization function."""
        # Test None value
        self.assertIsNone(clean_whois_date(None))
        
        # Test datetime object
        dt = datetime(2023, 5, 17, 14, 30, 0)
        self.assertEqual(clean_whois_date(dt), "2023-05-17T14:30:00")
        
        # Test list of datetimes
        dt_list = [dt, datetime(2024, 1, 1)]
        self.assertEqual(clean_whois_date(dt_list), "2023-05-17T14:30:00")
        
        # Test string representation
        self.assertEqual(clean_whois_date("2023-05-17"), "2023-05-17")

    def test_email_validation(self):
        """Test email syntax validation regex."""
        # Valid emails
        self.assertTrue(validate_email_format("user@example.com"))
        self.assertTrue(validate_email_format("first.last@sub.domain.co.uk"))
        self.assertTrue(validate_email_format("user+tag@domain.io"))
        self.assertTrue(validate_email_format("12345@domain.com"))
        
        # Invalid emails
        self.assertFalse(validate_email_format("user_at_example.com"))
        self.assertFalse(validate_email_format("user@example"))
        self.assertFalse(validate_email_format("@example.com"))
        self.assertFalse(validate_email_format("user@.com"))

    def test_disposable_email_detection(self):
        """Test temporary email detector."""
        self.assertTrue(is_disposable_email("mailinator.com"))
        self.assertTrue(is_disposable_email("YOPMAIL.COM"))  # Case insensitivity
        self.assertTrue(is_disposable_email("tempmail.com"))
        
        self.assertFalse(is_disposable_email("gmail.com"))
        self.assertFalse(is_disposable_email("yahoo.com.tr"))
        self.assertFalse(is_disposable_email("company.co"))

    @patch('socket.gethostbyname')
    def test_host_resolution_domain(self, mock_gethostbyname):
        """Test resolving hostname to IP."""
        mock_gethostbyname.return_value = "93.184.216.34"
        
        # Resolving domain
        ip = resolve_host_to_ip("example.com")
        self.assertEqual(ip, "93.184.216.34")
        mock_gethostbyname.assert_called_once_with("example.com")

    def test_host_resolution_ip_direct(self):
        """Test that passing an IP directly bypasses DNS resolution."""
        ip = resolve_host_to_ip("8.8.8.8")
        self.assertEqual(ip, "8.8.8.8")

    def test_report_generation(self):
        """Test JSON and HTML report writer functionality."""
        sample_data = {
            "timestamp": datetime.now().isoformat(),
            "domain": {
                "domain": "example.com",
                "whois": {"status": "success", "registrar": "IANA"},
                "dns": {"A": ["93.184.216.34"]},
                "subdomains_passive": ["www.example.com"],
                "subdomains_active": [],
                "ssl": {"status": "success", "subject_cn": "example.com"},
                "tech": {"status": "success", "detected_techs": ["Apache"]}
            },
            "ip": {
                "ip": "93.184.216.34",
                "geoip": {"status": "success", "country": "United States", "city": "Norwell"},
                "reverse_dns": {"status": "success", "hostname": "example.com"},
                "ports": [{"port": 80, "service": "HTTP", "status": "open", "banner": "Apache"}]
            },
            "email": {
                "email": "test@mailinator.com",
                "format_valid": True,
                "domain": "mailinator.com",
                "mx": {"has_mx": True, "servers": ["10 mail.mailinator.com"]},
                "disposable": True,
                "breach_check": {"status": "skipped", "message": "Key missing"}
            }
        }
        
        json_file = os.path.join(self.test_dir, "report.json")
        html_file = os.path.join(self.test_dir, "report.html")
        
        # Test JSON Generation
        self.assertTrue(generate_json_report(sample_data, json_file))
        self.assertTrue(os.path.exists(json_file))
        
        # Read file back and check content
        with open(json_file, "r", encoding="utf-8") as f:
            data_loaded = json.load(f)
        self.assertEqual(data_loaded["domain"]["domain"], "example.com")
        
        # Test HTML Generation
        self.assertTrue(generate_html_report(sample_data, html_file))
        self.assertTrue(os.path.exists(html_file))
        
        # Read HTML file and check for key content strings
        with open(html_file, "r", encoding="utf-8") as f:
            html_content = f.read()
        self.assertIn("OSINT TOOLKIT", html_content)
        self.assertIn("example.com", html_content)
        self.assertIn("93.184.216.34", html_content)
        self.assertIn("mailinator.com", html_content)

if __name__ == "__main__":
    unittest.main()
