"""
Advanced PassHunt - Network Password Security Scanner
Enhanced version with root capabilities and mobile data support
"""

__version__ = "2.0.0"
__author__ = "Security Researcher"
__license__ = "MIT"
__description__ = "Advanced network password security scanner with French/English password databases"

from .scanner import AdvancedPassHuntScanner
from .utils import load_enhanced_config, check_root_access

__all__ = ['AdvancedPassHuntScanner', 'load_enhanced_config', 'check_root_access']