from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Dict

@dataclass(frozen=True)
class Credential:
    """Represents a set of authentication credentials."""
    username: str
    password: str
    auth_type: str
    source: str

@dataclass(frozen=True)
class Exploit:
    """Defines a vulnerability exploit metadata."""
    cve_id: str
    name: str
    affected_brands: List[str]
    affected_models: List[str]
    success_rate: float

@dataclass
class Target:
    """Represents a network target and its properties."""
    ip: str
    port: int = 80
    brand: Optional[str] = None
    model: Optional[str] = None
    firmware: Optional[str] = None
    open_ports: List[int] = field(default_factory=list)
    vulnerabilities: List[str] = field(default_factory=list)

@dataclass
class ScanResult:
    """Contains the findings from a security scan of a target."""
    target: Target
    credentials_found: List[Credential] = field(default_factory=list)
    exploits_successful: List[Exploit] = field(default_factory=list)
    config_dumped: bool = False
    timestamp: datetime = field(default_factory=datetime.now)

@dataclass
class Report:
    """Aggregated scan results for reporting."""
    scan_results: List[ScanResult]
    total_targets: int
    success_count: int
    output_format: str

@dataclass
class ExploitResult:
    """Result of an individual exploit execution."""
    exploit: Exploit
    success: bool
    output: Optional[str] = None
    error: Optional[str] = None
