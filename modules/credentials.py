import logging
from typing import List, Set
from router_toolkit.models import Credential

logger = logging.getLogger(__name__)

class CredentialDatabase:
    """Manages and serves default and custom credential combinations."""

    def __init__(self):
        """Initializes an empty credential database."""
        self._db: List[Credential] = []

    def load_defaults(self) -> None:
        """Loads built-in default credentials for major router brands."""
        logger.info("Loading default credential database...")
        
        # Huawei
        self._add_batch("Huawei", [
            ("admin", "admin"),
            ("telecomadmin", "admintelecom"),
            ("root", "admin"),
            ("superuser", "superuser")
        ])

        # ZTE
        self._add_batch("ZTE", [
            ("admin", "admin"),
            ("admin", "1234"),
            ("admin", "Zte521"),
            ("support", "support")
        ])

        # TP-Link
        self._add_batch("TP-Link", [
            ("admin", "admin"),
            ("admin", "password")
        ])

        # Nokia
        self._add_batch("Nokia", [
            ("admin", "admin"),
            ("1234", "1234")
        ])

        # Fiberhome
        self._add_batch("Fiberhome", [
            ("admin", "admin"),
            ("admin", "gpon")
        ])

        # Generic / Common
        self._add_batch("Generic", [
            ("root", "root"),
            ("admin", "12345"),
            ("admin", "0000"),
            ("admin", "password")
        ])
        logger.info(f"Loaded {len(self._db)} default credentials.")

    def _add_batch(self, brand: str, combos: List[tuple]) -> None:
        """Helper to add multiple credentials for a specific source."""
        for username, password in combos:
            self._db.append(Credential(
                username=username,
                password=password,
                auth_type="Default",
                source=brand
            ))

    def load_from_file(self, file_path: str) -> None:
        """
        Loads additional credentials from an external .txt file.
        Format: username:password
        
        Args:
            file_path: Path to the credential list file.
        """
        logger.info(f"Loading credentials from {file_path}...")
        try:
            with open(file_path, "r") as f:
                for line in f:
                    line = line.strip()
                    if ":" in line:
                        user, pw = line.split(":", 1)
                        self.add_custom(user, pw, source=f"File:{file_path}")
        except FileNotFoundError:
            logger.error(f"Credential file not found: {file_path}")
        except Exception as e:
            logger.error(f"Error loading credentials from file: {e}")

    def get_by_brand(self, brand: str) -> List[Credential]:
        """
        Returns brand-specific credentials followed by generic ones.
        
        Args:
            brand: The detected brand of the target.
            
        Returns:
            A prioritized list of Credential objects.
        """
        brand_creds = [c for c in self._db if c.source.lower() == brand.lower()]
        generic_creds = [c for c in self._db if c.source.lower() == "generic"]
        
        # Use a set to avoid duplicates during merging
        seen: Set[tuple] = set()
        prioritized_list: List[Credential] = []
        
        for cred in brand_creds + generic_creds:
            combo = (cred.username, cred.password)
            if combo not in seen:
                prioritized_list.append(cred)
                seen.add(combo)
                
        return prioritized_list

    def add_custom(self, username: str, password: str, source: str = "Custom") -> None:
        """
        Adds a single custom credential to the database.
        
        Args:
            username: The username.
            password: The password.
            source: Label for the credential's origin.
        """
        self._db.append(Credential(
            username=username,
            password=password,
            auth_type="Custom",
            source=source
        ))
        logger.debug(f"Added custom credential: {username}")
