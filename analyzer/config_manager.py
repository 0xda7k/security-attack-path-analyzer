"""
Configuration Manager
Loads and manages configuration from config.yaml
"""

import yaml
from pathlib import Path
from typing import Dict, List, Any
import ipaddress

class Config:
    """Global configuration manager"""
    
    _instance = None
    _config = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(Config, cls).__new__(cls)
        return cls._instance
    
    def __init__(self):
        if self._config is None:
            self.load_config()
    
    def load_config(self, config_path: str = "config.yaml"):
        """Load configuration from YAML file"""
        config_file = Path(config_path)
        
        # Default config if file doesn't exist
        if not config_file.exists():
            config_file = Path(__file__).parent.parent / "config.yaml"
        
        if not config_file.exists():
            print(f"⚠️  Config file not found at {config_file}, using defaults")
            self._config = self._get_default_config()
            return
        
        try:
            with open(config_file, 'r') as f:
                self._config = yaml.safe_load(f)
            print(f"✅ Loaded configuration from {config_file}")
        except Exception as e:
            print(f"⚠️  Error loading config: {e}, using defaults")
            self._config = self._get_default_config()
    
    def _get_default_config(self) -> Dict:
        """Return default configuration"""
        return {
            'correlation': {
                'time_window_minutes': 30,
                'min_chain_events': 3,
                'confidence_threshold': 0.7,
                'max_chain_size': 150,
                'chain_time_gap_minutes': 45
            },
            'detection': {
                'failed_login_threshold': 3,
                'port_scan_threshold': 10,
                'c2_beacon_threshold': 5,
                'large_transfer_mb': 10
            },
            'whitelist': {
                'ips': ['8.8.8.8', '1.1.1.1', '52.96.0.0', '13.107.4.50'],
                'domains': ['google.com', 'microsoft.com', 'office365.com']
            },
            'blacklist': {
                'ips': [],
                'domains': []
            },
            'network': {
                'internal_ranges': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']
            },
            'performance': {
                'batch_size': 10000,
                'max_events_in_memory': 50000,
                'enable_caching': True,
                'cache_ttl_hours': 24
            },
            'upload': {
                'max_file_size_mb': 100,
                'allowed_extensions': ['.log', '.json', '.csv']
            }
        }
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value by dot-notation key"""
        keys = key.split('.')
        value = self._config
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value
    
    def is_whitelisted_ip(self, ip: str) -> bool:
        """Check if IP is in whitelist"""
        whitelist = self.get('whitelist.ips', [])
        return ip in whitelist
    
    def is_blacklisted_ip(self, ip: str) -> bool:
        """Check if IP is in blacklist"""
        blacklist = self.get('blacklist.ips', [])
        return ip in blacklist
    
    def is_whitelisted_domain(self, domain: str) -> bool:
        """Check if domain is in whitelist"""
        whitelist = self.get('whitelist.domains', [])
        domain_lower = domain.lower()
        
        for white_domain in whitelist:
            if domain_lower == white_domain.lower() or domain_lower.endswith('.' + white_domain.lower()):
                return True
        
        return False
    
    def is_blacklisted_domain(self, domain: str) -> bool:
        """Check if domain is in blacklist"""
        blacklist = self.get('blacklist.domains', [])
        domain_lower = domain.lower()
        
        for black_domain in blacklist:
            if domain_lower == black_domain.lower() or domain_lower.endswith('.' + black_domain.lower()):
                return True
        
        return False
    
    def is_internal_ip(self, ip: str) -> bool:
        """Check if IP is in internal network ranges"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            internal_ranges = self.get('network.internal_ranges', [])
            
            for range_str in internal_ranges:
                network = ipaddress.ip_network(range_str)
                if ip_obj in network:
                    return True
            
            return False
        except ValueError:
            return False

# Global config instance
config = Config()
