import json
import os
import logging
from datetime import datetime
from dataclasses import asdict
from typing import List
from colorama import Fore, Style, init
from tqdm import tqdm
from router_toolkit.models import ScanResult, Report
from router_toolkit.config import Config

# Initialize colorama
init(autoreset=True)
logger = logging.getLogger(__name__)

class Reporter:
    """Generates security audit reports in multiple formats."""

    def __init__(self, config: Config):
        """
        Initializes the reporter with project configuration.
        
        Args:
            config: Audit configuration parameters.
        """
        self.config = config
        self.output_dir = config.output_dir
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

    def _get_timestamp(self) -> str:
        """Returns a formatted timestamp for filenames."""
        return datetime.now().strftime("%Y%m%d_%H%M%S")

    def save_json(self, results: List[ScanResult]) -> str:
        """Saves scan results to a JSON file."""
        filepath = os.path.join(self.output_dir, f"report_{self._get_timestamp()}.json")
        try:
            data = [asdict(r) for r in results]
            # Custom encoder for datetime
            def json_serial(obj):
                if isinstance(obj, datetime):
                    return obj.isoformat()
                raise TypeError("Type not serializable")
                
            with open(filepath, "w") as f:
                json.dump(data, f, default=json_serial, indent=4)
            logger.info(f"JSON report saved to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to save JSON report: {e}")
            return ""

    def save_txt(self, results: List[ScanResult]) -> str:
        """Saves scan results to a plain text file."""
        filepath = os.path.join(self.output_dir, f"report_{self._get_timestamp()}.txt")
        try:
            with open(filepath, "w") as f:
                f.write(f"ROUTER AUDIT REPORT - {datetime.now()}\n")
                f.write("="*40 + "\n\n")
                for r in results:
                    f.write(f"Target: {r.target.ip} ({r.target.brand or 'Unknown'})\n")
                    f.write(f"Status: {'VULNERABLE' if r.credentials_found or r.exploits_successful else 'CLEAN'}\n")
                    if r.credentials_found:
                        f.write(f"Credentials: {r.credentials_found}\n")
                    if r.exploits_successful:
                        f.write(f"Exploits: {[e.cve_id for e in r.exploits_successful]}\n")
                    f.write("-" * 20 + "\n")
            logger.info(f"Text report saved to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to save text report: {e}")
            return ""

    def save_html(self, results: List[ScanResult]) -> str:
        """Saves scan results to a color-coded HTML report."""
        filepath = os.path.join(self.output_dir, f"report_{self._get_timestamp()}.html")
        try:
            html = "<html><head><title>Router Audit</title><style>"
            html += "body { font-family: sans-serif; } .vulnerable { color: red; } .clean { color: green; }"
            html += "</style></head><body><h1>Audit Results</h1>"
            for r in results:
                is_vuln = bool(r.credentials_found or r.exploits_successful)
                status_class = "vulnerable" if is_vuln else "clean"
                html += f"<div class='{status_class}'><h3>{r.target.ip}</h3>"
                html += f"<p>Brand: {r.target.brand or 'Unknown'}</p></div>"
            html += "</body></html>"
            with open(filepath, "w") as f:
                f.write(html)
            return filepath
        except Exception as e:
            logger.error(f"Failed to save HTML report: {e}")
            return ""

    def print_console(self, result: ScanResult) -> None:
        """Outputs a colored summary of a single scan result."""
        ip = result.target.ip
        brand = result.target.brand or "Unknown"
        if result.credentials_found or result.exploits_successful:
            print(f"{Fore.RED}[!] VULNERABLE: {ip} ({brand})")
            for c in result.credentials_found:
                print(f"    {Fore.YELLOW}[+] Found: {c.username}:{c.password}")
            for e in result.exploits_successful:
                print(f"    {Fore.YELLOW}[+] Exploit: {e.cve_id}")
        else:
            print(f"{Fore.GREEN}[*] Clean: {ip} ({brand})")

    def show_progress(self, total: int):
        """Returns a tqdm progress bar instance."""
        return tqdm(total=total, desc="Auditing", unit="target", bar_format='{l_bar}{bar:20}{r_bar}')
