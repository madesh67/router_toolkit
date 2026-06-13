import unittest
from unittest.mock import MagicMock, patch
from router_toolkit.config import Config
from router_toolkit.modules.discovery import TargetDiscovery
from router_toolkit.models import Target

class TestTargetDiscovery(unittest.TestCase):
    """Unit tests for the TargetDiscovery module."""

    def setUp(self):
        """Initializes the discovery module with a default config."""
        self.config = Config(timeout=1, max_threads=2)
        self.discovery = TargetDiscovery(self.config)

    @patch('subprocess.run')
    def test_get_default_gateway_success(self, mock_run):
        """Tests successful parsing of ipconfig output."""
        mock_run.return_value.stdout = "Default Gateway . . . . . . . . . : 192.168.1.1"
        mock_run.return_value.returncode = 0
        
        gateway = self.discovery.get_default_gateway()
        self.assertEqual(gateway, "192.168.1.1")

    @patch('subprocess.run')
    def test_get_default_gateway_failure(self, mock_run):
        """Tests handling of failed ipconfig command."""
        mock_run.side_effect = Exception("Command not found")
        
        gateway = self.discovery.get_default_gateway()
        self.assertEqual(gateway, "")

    @patch('router_toolkit.modules.discovery.TargetDiscovery._ping_target')
    def test_ping_sweep(self, mock_ping):
        """Tests that ping sweep correctly identifies responsive hosts."""
        # Mock responsive vs non-responsive hosts
        mock_ping.side_effect = lambda ip: ip in ["192.168.1.1", "192.168.1.5"]
        
        ip_range = ["192.168.1.1", "192.168.1.2", "192.168.1.5"]
        responsive = self.discovery.ping_sweep(ip_range)
        
        self.assertIn("192.168.1.1", responsive)
        self.assertIn("192.168.1.5", responsive)
        self.assertNotIn("192.168.1.2", responsive)

    @patch('socket.create_connection')
    def test_check_port_open(self, mock_conn):
        """Tests port check when the port is open."""
        mock_conn.return_value.__enter__.return_value = MagicMock()
        
        is_open = self.discovery._check_port("127.0.0.1", 80)
        self.assertTrue(is_open)

    @patch('requests.get')
    def test_fingerprint_device_huawei(self, mock_get):
        """Tests fingerprinting logic for a Huawei device."""
        mock_response = MagicMock()
        mock_response.headers = {"Server": "HuaweiHomeGateway"}
        mock_response.text = "<html>Welcome to Huawei</html>"
        mock_get.return_value = mock_response
        
        target = self.discovery.fingerprint_device("192.168.1.1")
        self.assertEqual(target.brand, "Huawei")

if __name__ == '__main__':
    unittest.main()
