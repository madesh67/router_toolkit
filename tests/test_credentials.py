import unittest
import os
from router_toolkit.modules.credentials import CredentialDatabase

class TestCredentialDatabase(unittest.TestCase):
    """Unit tests for the CredentialDatabase module."""

    def setUp(self):
        """Initializes an empty database for testing."""
        self.db = CredentialDatabase()

    def test_load_defaults(self):
        """Verifies that default credentials are loaded correctly."""
        self.db.load_defaults()
        self.assertGreater(len(self.db._db), 0)
        
        # Check for specific brand content
        huawei_creds = [c for c in self.db._db if c.source == "Huawei"]
        self.assertGreater(len(huawei_creds), 0)

    def test_get_by_brand_prioritization(self):
        """Ensures brand-specific credentials appear before generic ones."""
        self.db.add_custom("gen_user", "gen_pw", source="Generic")
        self.db.add_custom("brand_user", "brand_pw", source="Huawei")
        
        results = self.db.get_by_brand("Huawei")
        self.assertEqual(results[0].username, "brand_user")
        self.assertEqual(results[1].username, "gen_user")

    def test_add_custom(self):
        """Tests manual addition of credentials."""
        self.db.add_custom("test_user", "test_pw")
        self.assertEqual(len(self.db._db), 1)
        self.assertEqual(self.db._db[0].username, "test_user")

    def test_load_from_file(self):
        """Tests loading credentials from an external file."""
        test_file = "test_creds.txt"
        with open(test_file, "w") as f:
            f.write("user1:pass1\nuser2:pass2")
        
        try:
            self.db.load_from_file(test_file)
            self.assertEqual(len(self.db._db), 2)
            self.assertEqual(self.db._db[0].username, "user1")
        finally:
            if os.path.exists(test_file):
                os.remove(test_file)

if __name__ == '__main__':
    unittest.main()
