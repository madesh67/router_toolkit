import unittest
from unittest.mock import MagicMock, patch
from router_toolkit.config import Config
from router_toolkit.modules.auth_tester import AuthTester
from router_toolkit.models import Target, Credential

class TestAuthTester(unittest.TestCase):
    """Unit tests for the AuthTester module."""

    def setUp(self):
        """Initializes the auth tester with mock data."""
        self.config = Config(timeout=1, max_threads=2)
        self.target = Target(ip="192.168.1.1", port=80, brand="Huawei")
        self.tester = AuthTester(self.target, self.config)
        self.cred = Credential("admin", "admin", "Default", "Huawei")

    @patch('requests.Session.get')
    @patch('requests.Session.post')
    def test_http_form_login_success(self, mock_post, mock_get):
        """Tests successful form login detection."""
        # Mock GET to return a login form
        mock_get.return_value.text = '<form action="/login"><input name="user"><input type="password" name="pw"></form>'
        
        # Mock POST to return a success indicator
        mock_post.return_value.text = "Welcome to Dashboard logout"
        mock_post.return_value.url = "http://192.168.1.1/index.asp"
        
        self.assertTrue(self.tester.test_http_form_login(self.cred))

    @patch('requests.Session.get')
    def test_http_basic_auth_success(self, mock_get):
        """Tests successful HTTP Basic Authentication."""
        mock_get.return_value.status_code = 200
        self.assertTrue(self.tester.test_http_basic_auth(self.cred))

    @patch('requests.Session.get')
    def test_auth_bypass_cve_2018_10561_success(self, mock_get):
        """Tests successful GPON auth bypass validation."""
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = "System Status Page"
        self.assertTrue(self.tester.test_auth_bypass_cve_2018_10561())

    @patch('requests.Session.get')
    def test_config_disclosure_found(self, mock_get):
        """Tests detection of exposed configuration files."""
        mock_get.return_value.status_code = 200
        mock_get.return_value.headers = {"Content-Type": "application/octet-stream"}
        mock_get.return_value.content = b"Binary config data..."
        
        disclosure = self.tester.test_config_disclosure()
        self.assertIsNotNone(disclosure)
        self.assertEqual(disclosure["status"], "exposed")

    @patch('telnetlib.Telnet')
    def test_telnet_login_success(self, mock_telnet):
        """Tests successful Telnet login simulation."""
        mock_instance = mock_telnet.return_value
        mock_instance.expect.return_value = (0, MagicMock(), b"admin#")
        
        self.assertTrue(self.tester.test_telnet_login(self.cred))

    @patch('router_toolkit.modules.auth_tester.AuthTester._test_single_cred')
    def test_run_all_orchestration(self, mock_test_single):
        """Verifies that run_all correctly orchestrates tests."""
        mock_test_single.return_value = self.cred
        
        result = self.tester.run_all([self.cred])
        self.assertEqual(len(result.credentials_found), 1)
        self.assertEqual(result.credentials_found[0].username, "admin")

if __name__ == '__main__':
    unittest.main()
