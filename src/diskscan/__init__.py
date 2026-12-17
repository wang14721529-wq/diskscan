"""diskscan - read-only disk usage / duplicate finder, junction and hard-link safe."""
from .core import DupGroup, ScanResult, find_duplicates, human, scan_usage

__version__ = "1.0.0"
__all__ = ["DupGroup", "ScanResult", "find_duplicates", "human", "scan_usage", "__version__"]
