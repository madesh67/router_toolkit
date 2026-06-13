import logging
import subprocess
import socket
import re
import requests
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Optional
from router_toolkit.config import Config
from router_toolkit.models import Target

# Set up logging for this module
logger = logging.getLogger(__name__)

class TargetDiscovery:
    """Finds and fingerprints router targets on a network."""

    def __init__(self, config: Config):
        """
        Initializes the discovery module with configuration.
        
        Args:
            config: An instance of the Config class containing audit parameters.
        """
        self.config = config

    def get_default_gateway(self) -> str:
        """
        Parses ipconfig output on Windows to return the default gateway IP.
        
        Returns:
            The IPv4 address of the default gateway, or an empty string if not found.
        """
        logger.info("Attempting to discover default gateway...")
        try:
            # Hide console window if executing from a GUI application
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            
            result = subprocess.run(
                ["ipconfig"], 
                capture_output=True, 
                text=True, 
                check=True,
                startupinfo=startupinfo
            )
            match = re.search(r"Default Gateway[ .]*: ([\d.]+)", result.stdout)
            if match:
                gateway = match.group(1)
                logger.info(f"Discovered gateway: {gateway}")
                return gateway
        except subprocess.CalledProcessError as e:
            logger.error(f"ipconfig failed with exit code {e.returncode}")
        except Exception as e:
            logger.error(f"Unexpected error during gateway discovery: {e}", exc_info=True)
        return ""

    def ping_sweep(self, ip_range: List[str]) -> List[str]:
        """
        Performs a concurrent ping sweep across a list of IPs.
        
        Args:
            ip_range: A list of IP addresses to probe.
            
        Returns:
            A list of IPs that responded to the ping request.
        """
        logger.info(f"Starting ping sweep of {len(ip_range)} addresses...")
        responsive_ips: List[str] = []
        
        with ThreadPoolExecutor(max_workers=self.config.max_threads) as executor:
            # Map IPs to the internal ping worker
            results = executor.map(self._ping_target, ip_range)
            for ip, is_up in zip(ip_range, results):
                if is_up:
                    responsive_ips.append(ip)
        
        logger.info(f"Ping sweep complete. Found {len(responsive_ips)} active hosts.")
        return responsive_ips

    def _ping_target(self, ip: str) -> bool:
        """
        Internal worker to ping a single IP on Windows.
        
        Args:
            ip: Target IP address.
            
        Returns:
            True if the target responded, False otherwise.
        """
        try:
            timeout_ms = str(int(self.config.timeout * 1000))
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            
            res = subprocess.run(
                ["ping", "-n", "1", "-w", timeout_ms, ip], 
                capture_output=True,
                startupinfo=startupinfo
            )
            return res.returncode == 0
        except Exception as e:
            logger.debug(f"Ping failed for {ip}: {e}")
            return False

    def port_scan(self, ip: str, ports: List[int]) -> Dict[int, bool]:
        """
        Scans specific TCP ports on an IP to check if they are open.
        
        Args:
            ip: Target IP address.
            ports: List of TCP ports to scan.
            
        Returns:
            A dictionary mapping port numbers to their open status (bool).
        """
        logger.debug(f"Scanning ports on {ip}: {ports}")
        results: Dict[int, bool] = {}
        
        with ThreadPoolExecutor(max_workers=self.config.max_threads) as executor:
            future_to_port = {
                executor.submit(self._check_port, ip, port): port for port in ports
            }
            for future in future_to_port:
                port = future_to_port[future]
                try:
                    results[port] = future.result()
                except Exception as e:
                    logger.error(f"Port scan error on {ip}:{port} - {e}")
                    results[port] = False
        return results

    def _check_port(self, ip: str, port: int) -> bool:
        """
        Attempts a TCP connection to a single port.
        
        Args:
            ip: Target IP.
            port: Target Port.
            
        Returns:
            True if connection succeeded, False otherwise.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.config.timeout):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

    def fingerprint_device(self, ip: str) -> Target:
        """
        Identifies device brand and model via HTTP banner grabbing and header analysis.
        
        Args:
            ip: Target IP address.
            
        Returns:
            A Target object populated with identified metadata.
        """
        logger.info(f"Attempting to fingerprint device at {ip}...")
        target = Target(ip=ip)
        
        # Test common management ports for fingerprinting
        for port in [80, 443, 8080, 8443]:
            try:
                protocol = "https" if port in [443, 8443] else "http"
                url = f"{protocol}://{ip}:{port}"
                
                # verify=False for self-signed certificates common in routers
                response = requests.get(
                    url, 
                    timeout=self.config.timeout, 
                    verify=False,
                    allow_redirects=True
                )
                
                server_header = response.headers.get("Server", "").lower()
                body_content = response.text.lower()
                
                # Check against known brands in config
                for brand in self.config.BRANDS:
                    if brand.lower() in server_header or brand.lower() in body_content:
                        target.brand = brand
                        target.port = port
                        logger.info(f"Successfully fingerprinted {ip} as {brand}")
                        return target
                
                # Record the first responsive port as the default even if brand unknown
                if not target.port:
                    target.port = port
                    
            except requests.exceptions.RequestException as e:
                logger.debug(f"Fingerprinting failed on {ip}:{port} - {e}")
                continue
                
        return target
