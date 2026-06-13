from dataclasses import dataclass
from typing import Optional, List

@dataclass
class Config:
    """Project-wide configuration and constraints."""
    timeout: int = 5
    max_threads: int = 10
    delay_between_requests: float = 0.5
    proxy: Optional[str] = None
    output_dir: str = "results"
    verbose: bool = False
    custom_wordlist: Optional[str] = None
    
    # Discovery Constants
    COMMON_ROUTER_IPS: List[str] = ("192.168.1.1", "192.168.0.1", "192.168.100.1", "10.0.0.1", "172.16.0.1")
    AUDIT_PORTS: List[int] = (21, 22, 23, 80, 443, 8080, 8443)
    
    # Fingerprinting Keywords
    BRANDS: List[str] = (
        "Huawei", "ZTE", "TP-Link", "Nokia", 
        "Fiberhome", "VSOL", "Technicolor"
    )
