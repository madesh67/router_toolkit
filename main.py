import sys
import logging
from colorama import Fore, Style, init
from router_toolkit.config import Config
from router_toolkit.modules.discovery import TargetDiscovery
from router_toolkit.modules.credentials import CredentialDatabase
from router_toolkit.modules.auth_tester import AuthTester
from router_toolkit.modules.exploits import ExploitRunner
from router_toolkit.modules.reporter import Reporter
from router_toolkit.models import ScanResult

# Initialize colorama and logging
init(autoreset=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.FileHandler("audit.log"), logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("Main")

class RouterExploitToolkit:
    """Orchestrates the router security audit workflow."""

    def __init__(self):
        self.config = Config()
        self.discovery = TargetDiscovery(self.config)
        self.creds_db = CredentialDatabase()
        self.reporter = Reporter(self.config)
        self.creds_db.load_defaults()

    def show_banner(self) -> None:
        """Displays the toolkit banner."""
        banner = f"""
{Fore.CYAN}    ____             __              ______            __      _ __
   / __ \____  __  __/ /____  _____  / ____/  _________  / /___  (_) /_
  / /_/ / __ \/ / / / __/ _ \/ ___/ / __/ | |/_/ __ \/ / __ \/ / __/
 / _, _/ /_/ / /_/ / /_/  __/ /    / /____>  </ /_/ / / /_/ / / / /_
/_/ |_|\____/\__,_/\__/\___/_/    /_____/_/|_/ .___/_/\____/_/\__/
                                            /_/
{Fore.YELLOW}             -- Windows-Compatible Router Security Toolkit --
        """
        print(banner)

    def show_menu(self) -> str:
        """Displays the main menu and captures user choice."""
        print(f"\n{Fore.WHITE}Main Menu:")
        print("1. [Auto Scan & Exploit] - Scan local network and audit targets")
        print("2. [Single Target Attack] - Run full audit on a specific IP")
        print("3. [Credential Test Only] - Brute-force credentials on a target")
        print("4. [Exploit Only] - Run known CVEs against a target")
        print("5. [Exit]")
        return input(f"\n{Fore.GREEN}Choice > ")

    def audit_target(self, ip: str) -> ScanResult:
        """Runs the full audit lifecycle on a single target IP."""
        logger.info(f"Starting audit for {ip}")
        
        # 1. Fingerprint
        target = self.discovery.fingerprint_device(ip)
        
        # 2. Get prioritized credentials
        creds = self.creds_db.get_by_brand(target.brand or "Generic")
        
        # 3. Test Credentials & Bypasses
        auth_tester = AuthTester(target, self.config)
        result = auth_tester.run_all(creds)
        
        # 4. Run Exploits
        exploit_runner = ExploitRunner(target, self.config)
        exploit_results = exploit_runner.run_all()
        for ex in exploit_results:
            result.exploits_successful.append(ex.exploit)
            
        return result

    def run(self) -> None:
        """Main execution loop."""
        self.show_banner()
        while True:
            choice = self.show_menu()
            
            if choice == "1":
                gateway = self.discovery.get_default_gateway()
                if not gateway:
                    print(f"{Fore.RED}[!] Could not detect gateway. Enter IP range manually.")
                    continue
                
                # Assume /24 for simplification in this example
                base_ip = ".".join(gateway.split(".")[:-1])
                ip_range = [f"{base_ip}.{i}" for i in range(1, 255)]
                
                print(f"[*] Sweeping network {base_ip}.0/24...")
                active_ips = self.discovery.ping_sweep(ip_range)
                
                all_results = []
                with self.reporter.show_progress(len(active_ips)) as pbar:
                    for ip in active_ips:
                        res = self.audit_target(ip)
                        all_results.append(res)
                        self.reporter.print_console(res)
                        pbar.update(1)
                
                self.reporter.save_json(all_results)
                self.reporter.save_html(all_results)
                print(f"\n{Fore.CYAN}[+] Audit complete. Reports saved in {self.config.output_dir}/")

            elif choice == "2":
                ip = input("Target IP: ")
                res = self.audit_target(ip)
                self.reporter.print_console(res)
                self.reporter.save_json([res])

            elif choice == "5":
                print(f"{Fore.YELLOW}Exiting...")
                break
            else:
                print(f"{Fore.RED}Invalid choice.")

if __name__ == "__main__":
    try:
        toolkit = RouterExploitToolkit()
        toolkit.run()
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}Interrupted by user. Exiting...")
        sys.exit(0)
