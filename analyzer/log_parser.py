"""
Universal Log Parser
Handles multiple log formats: CEF, JSON, CSV, Syslog
Normalizes all events into a standard format for analysis
"""

import json
import csv
import re
import logging
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
from enum import Enum

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class LogSource(Enum):
    """Supported log sources"""
    FIREWALL = "firewall"
    WINDOWS_SECURITY = "windows_security"
    DNS = "dns"
    WEB_PROXY = "web_proxy"
    EDR = "edr"
    UNKNOWN = "unknown"

class EventType(Enum):
    """Standardized event types"""
    NETWORK_CONNECTION = "network_connection"
    AUTHENTICATION = "authentication"
    PROCESS_EXECUTION = "process_execution"
    DNS_QUERY = "dns_query"
    WEB_REQUEST = "web_request"
    FILE_ACCESS = "file_access"
    REGISTRY_MODIFICATION = "registry_modification"
    SCHEDULED_TASK = "scheduled_task"
    UNKNOWN = "unknown"

@dataclass
class NormalizedEvent:
    """Standardized event structure"""
    timestamp: datetime
    source: LogSource
    event_type: EventType
    severity: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    user: Optional[str] = None
    host: Optional[str] = None
    process: Optional[str] = None
    command_line: Optional[str] = None
    action: Optional[str] = None
    url: Optional[str] = None
    domain: Optional[str] = None
    file_path: Optional[str] = None
    raw_data: Optional[Dict[str, Any]] = None
    
    # Aliases for backward compatibility
    @property
    def dest_ip(self):
        """Alias for destination_ip"""
        return self.destination_ip
    
    @property
    def dest_port(self):
        """Alias for destination_port"""
        return self.destination_port
    
    @property
    def bytes_sent(self):
        """Extract bytes sent from raw_data if available"""
        if self.raw_data and 'cn2' in self.raw_data and self.raw_data.get('cn2Label') == 'BytesOut':
            return self.raw_data['cn2']
        return 0
    
    def to_dict(self):
        """Convert to dictionary with datetime serialization"""
        d = asdict(self)
        d['timestamp'] = self.timestamp.isoformat()
        d['source'] = self.source.value
        d['event_type'] = self.event_type.value
        return d

class CEFParser:
    """Parser for Common Event Format (CEF) logs"""
    
    CEF_PATTERN = re.compile(
        r'CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)'
    )
    
    @staticmethod
    def parse(log_line: str) -> Optional[NormalizedEvent]:
        """Parse a CEF format log line"""
        try:
            match = CEFParser.CEF_PATTERN.match(log_line)
            if not match:
                logger.debug(f"CEF pattern did not match: {log_line[:100]}")
                return None
            
            version, device_vendor, device_product, device_version, \
            signature_id, name, severity, extensions = match.groups()
            
            # Parse extension fields
            ext_data = CEFParser._parse_extensions(extensions)
            
            # Parse timestamp
            timestamp = CEFParser._parse_timestamp(ext_data.get('rt', ''))
            
            # Map severity with error handling
            try:
                sev_num = int(severity) if severity.isdigit() else 5
            except (ValueError, TypeError):
                logger.warning(f"Invalid severity value: {severity}, defaulting to MEDIUM")
                sev_num = 5
            
            sev_level = 'MEDIUM'
            if sev_num <= 3:
                sev_level = 'LOW'
            elif sev_num >= 7:
                sev_level = 'HIGH'
            
            # Parse ports with error handling
            try:
                source_port = int(ext_data.get('spt', 0)) if ext_data.get('spt') else None
            except (ValueError, TypeError):
                source_port = None
                logger.debug(f"Invalid source port: {ext_data.get('spt')}")
            
            try:
                dest_port = int(ext_data.get('dpt', 0)) if ext_data.get('dpt') else None
            except (ValueError, TypeError):
                dest_port = None
                logger.debug(f"Invalid destination port: {ext_data.get('dpt')}")
            
            return NormalizedEvent(
                timestamp=timestamp,
                source=LogSource.FIREWALL,
                event_type=EventType.NETWORK_CONNECTION,
                severity=sev_level,
                source_ip=ext_data.get('src'),
                destination_ip=ext_data.get('dst'),
                source_port=source_port,
                destination_port=dest_port,
                protocol=ext_data.get('proto'),
                action=ext_data.get('act'),
                raw_data={
                    'device_vendor': device_vendor,
                    'device_product': device_product,
                    'signature_id': signature_id,
                    'name': name,
                    'extensions': ext_data
                }
            )
        except Exception as e:
            logger.error(f"Error parsing CEF log: {e} - Line: {log_line[:100]}")
            return None
    
    @staticmethod
    def _parse_extensions(extensions: str) -> Dict[str, str]:
        """Parse CEF extension fields"""
        ext_data = {}
        # Pattern to match key=value pairs, handling spaces in values
        pattern = r'(\w+)=([^\s]+(?:\s+[^\s=]+)*?)(?=\s+\w+=|$)'
        matches = re.finditer(pattern, extensions)
        
        for match in matches:
            key, value = match.groups()
            ext_data[key] = value.strip()
        
        return ext_data
    
    @staticmethod
    def _parse_timestamp(timestamp_str: str) -> datetime:
        """Parse various timestamp formats"""
        if not timestamp_str:
            return datetime.now()
        
        formats = [
            '%b %d %Y %H:%M:%S',
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%dT%H:%M:%S.%f',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%dT%H:%M:%S.%fZ',
        ]
        
        for fmt in formats:
            try:
                return datetime.strptime(timestamp_str, fmt)
            except ValueError:
                continue
        
        logger.warning(f"Could not parse timestamp: {timestamp_str}, using current time")
        return datetime.now()

class WindowsSecurityParser:
    """Parser for Windows Security Event logs (JSON format)"""
    
    @staticmethod
    def parse(log_entry: Dict[str, Any]) -> Optional[NormalizedEvent]:
        """Parse a Windows Security log entry"""
        try:
            # Parse timestamp with fallback
            try:
                timestamp = datetime.fromisoformat(log_entry['timestamp'])
            except (KeyError, ValueError, TypeError) as e:
                logger.warning(f"Invalid timestamp in Windows log: {e}, using current time")
                timestamp = datetime.now()
            
            event_id = log_entry.get('event_id', 0)
            
            # Determine event type based on event ID
            event_type = WindowsSecurityParser._map_event_type(event_id)
            
            # Map severity
            severity_map = {
                'Information': 'LOW',
                'Warning': 'MEDIUM',
                'Error': 'HIGH',
                'Critical': 'HIGH'
            }
            severity = severity_map.get(log_entry.get('severity', 'Information'), 'LOW')
            
            return NormalizedEvent(
                timestamp=timestamp,
                source=LogSource.WINDOWS_SECURITY,
                event_type=event_type,
                severity=severity,
                user=log_entry.get('user'),
                host=log_entry.get('computer'),
                source_ip=log_entry.get('source_ip'),
                process=log_entry.get('process'),
                command_line=log_entry.get('command_line'),
                action=log_entry.get('event_type'),
                raw_data=log_entry
            )
        except Exception as e:
            logger.error(f"Error parsing Windows Security log: {e}")
            return None
    
    @staticmethod
    def _map_event_type(event_id: int) -> EventType:
        """Map Windows event IDs to standardized event types"""
        event_map = {
            4624: EventType.AUTHENTICATION,  # Successful logon
            4625: EventType.AUTHENTICATION,  # Failed logon
            4672: EventType.AUTHENTICATION,  # Special privileges assigned
            4688: EventType.PROCESS_EXECUTION,  # Process created
            4698: EventType.SCHEDULED_TASK,  # Scheduled task created
            4720: EventType.AUTHENTICATION,  # User account created
            4732: EventType.AUTHENTICATION,  # Member added to group
        }
        return event_map.get(event_id, EventType.UNKNOWN)

class DNSParser:
    """Parser for DNS logs (JSON format)"""
    
    @staticmethod
    def parse(log_entry: Dict[str, Any]) -> Optional[NormalizedEvent]:
        """Parse a DNS log entry"""
        try:
            # Parse timestamp with fallback
            try:
                timestamp = datetime.fromisoformat(log_entry['timestamp'])
            except (KeyError, ValueError, TypeError) as e:
                logger.warning(f"Invalid timestamp in DNS log: {e}, using current time")
                timestamp = datetime.now()
            
            # Determine severity based on response code
            severity = 'LOW'
            if log_entry.get('response_code') == 'NXDOMAIN':
                severity = 'MEDIUM'
            
            return NormalizedEvent(
                timestamp=timestamp,
                source=LogSource.DNS,
                event_type=EventType.DNS_QUERY,
                severity=severity,
                source_ip=log_entry.get('source_ip') or log_entry.get('client_ip'),
                destination_ip=log_entry.get('resolved_ip') or log_entry.get('server'),
                domain=log_entry.get('query_name') or log_entry.get('query'),
                action=log_entry.get('response_code'),
                raw_data=log_entry
            )
        except Exception as e:
            logger.error(f"Error parsing DNS log: {e}")
            return None

class WebProxyParser:
    """Parser for Web Proxy logs (CSV format)"""
    
    @staticmethod
    def parse(log_entry: Dict[str, Any]) -> Optional[NormalizedEvent]:
        """Parse a Web Proxy log entry"""
        try:
            # Parse timestamp with fallback
            try:
                timestamp = datetime.fromisoformat(log_entry['timestamp'])
            except (KeyError, ValueError, TypeError) as e:
                logger.warning(f"Invalid timestamp in Web Proxy log: {e}, using current time")
                timestamp = datetime.now()
            
            # Determine severity based on category and status
            severity = 'LOW'
            category = log_entry.get('category', '').lower()
            if 'malware' in category or 'suspicious' in category:
                severity = 'HIGH'
            elif 'unknown' in category:
                severity = 'MEDIUM'
            
            return NormalizedEvent(
                timestamp=timestamp,
                source=LogSource.WEB_PROXY,
                event_type=EventType.WEB_REQUEST,
                severity=severity,
                source_ip=log_entry.get('src_ip'),
                user=log_entry.get('user'),
                url=log_entry.get('url'),
                action=log_entry.get('action'),
                raw_data=log_entry
            )
        except Exception as e:
            logger.error(f"Error parsing Web Proxy log: {e}")
            return None

class EDRParser:
    """Parser for EDR logs (JSON format)"""
    
    @staticmethod
    def parse(log_entry: Dict[str, Any]) -> Optional[NormalizedEvent]:
        """Parse an EDR log entry"""
        try:
            # Parse timestamp with fallback
            try:
                timestamp = datetime.fromisoformat(log_entry['timestamp'])
            except (KeyError, ValueError, TypeError) as e:
                logger.warning(f"Invalid timestamp in EDR log: {e}, using current time")
                timestamp = datetime.now()
            
            # Map threat level to severity (handle both 'severity' and 'threat_level' fields)
            threat_map = {
                'low': 'LOW',
                'medium': 'MEDIUM',
                'high': 'HIGH',
                'critical': 'HIGH'
            }
            severity_field = log_entry.get('severity') or log_entry.get('threat_level', 'low')
            severity = threat_map.get(severity_field.lower(), 'LOW')
            
            # Determine event type
            event_type_map = {
                'process_start': EventType.PROCESS_EXECUTION,
                'process_creation': EventType.PROCESS_EXECUTION,
                'process_injection': EventType.PROCESS_EXECUTION,
                'credential_access': EventType.AUTHENTICATION,
                'remote_execution': EventType.PROCESS_EXECUTION,
                'persistence': EventType.SCHEDULED_TASK,
            }
            event_type = event_type_map.get(
                log_entry.get('event_type', '').lower(), 
                EventType.PROCESS_EXECUTION
            )
            
            return NormalizedEvent(
                timestamp=timestamp,
                source=LogSource.EDR,
                event_type=event_type,
                severity=severity,
                host=log_entry.get('host'),
                user=log_entry.get('user'),
                process=log_entry.get('process_name'),
                command_line=log_entry.get('command_line'),
                file_path=log_entry.get('process_path'),
                action=log_entry.get('event_type'),
                raw_data=log_entry
            )
        except Exception as e:
            logger.error(f"Error parsing EDR log: {e}")
            return None

class UniversalLogParser:
    """Main log parser that handles all formats"""
    
    def __init__(self, log_directory: str = "../logs"):
        self.log_directory = Path(log_directory)
        self.events: List[NormalizedEvent] = []
        self.stats = {
            'total_parsed': 0,
            'parse_errors': 0,
            'by_source': {},
            'by_severity': {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0}
        }
    
    def parse_all_logs(self) -> List[NormalizedEvent]:
        """Parse all logs in the directory"""
        print(f"\n🔍 Parsing logs from: {self.log_directory}\n")
        
        # Try standard filenames first
        self._parse_firewall_logs()
        self._parse_windows_security_logs()
        self._parse_dns_logs()
        self._parse_web_proxy_logs()
        self._parse_edr_logs()
        
        # If no events found, try auto-detection on all files
        if len(self.events) == 0:
            self._parse_files_auto_detect()
        
        # Sort events by timestamp
        self.events.sort(key=lambda e: e.timestamp)
        
        self._print_stats()
        return self.events
    
    def _parse_files_auto_detect(self):
        """Auto-detect and parse files based on extension and content"""
        log_dir = Path(self.log_directory)
        
        for file_path in log_dir.iterdir():
            if not file_path.is_file():
                continue
            
            ext = file_path.suffix.lower()
            
            # Skip already processed standard files
            if file_path.name in ['firewall_logs.log', 'windows_security.json', 'dns_logs.json', 
                                   'web_proxy_logs.csv', 'edr_logs.json']:
                continue
            
            try:
                if ext == '.log':
                    # Try CEF format (firewall)
                    self._parse_generic_firewall_file(file_path)
                elif ext == '.json':
                    # Try to detect: Windows, DNS, or EDR
                    self._parse_generic_json_file(file_path)
                elif ext == '.csv':
                    # Try web proxy format
                    self._parse_generic_csv_file(file_path)
                elif ext in ['.pcap', '.pcapng']:
                    # Parse PCAP files
                    self._parse_pcap_file(file_path)
            except Exception as e:
                logger.warning(f"Error parsing {file_path.name}: {e}")
    
    def _parse_generic_firewall_file(self, file_path: Path):
        """Parse a generic firewall log file (CEF format)"""
        count = 0
        errors = 0
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    try:
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue
                        if line.startswith('CEF:'):
                            event = CEFParser.parse(line)
                            if event:
                                self.events.append(event)
                                count += 1
                                self.stats['total_parsed'] += 1
                                self._update_stats(event)
                    except Exception as e:
                        errors += 1
                        self.stats['parse_errors'] += 1
        except Exception as e:
            logger.error(f"Error reading {file_path.name}: {e}")
        
        if count > 0:
            print(f"✓ Parsed {count} firewall events from {file_path.name} ({errors} errors)")
    
    def _parse_generic_json_file(self, file_path: Path):
        """Parse a generic JSON file and detect type"""
        count = 0
        errors = 0
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                logs = json.load(f)
            
            if not isinstance(logs, list):
                return
            
            if len(logs) == 0:
                return
            
            # Detect type from first entry
            first_entry = logs[0]
            
            # Windows Security: has event_id, event_type
            if 'event_id' in first_entry or 'EventID' in first_entry:
                parser = WindowsSecurityParser
                source_name = "Windows Security"
            # DNS: has query_name, query_type
            elif 'query_name' in first_entry or 'domain' in first_entry:
                parser = DNSParser
                source_name = "DNS"
            # EDR: has process_name, file_path, threat_type, signature
            elif 'process_name' in first_entry or 'process' in first_entry or 'threat_type' in first_entry or 'signature' in first_entry:
                parser = EDRParser
                source_name = "EDR"
            else:
                # Try all parsers
                return
            
            for idx, log_entry in enumerate(logs):
                try:
                    event = parser.parse(log_entry)
                    if event:
                        self.events.append(event)
                        count += 1
                        self.stats['total_parsed'] += 1
                        self._update_stats(event)
                except Exception as e:
                    errors += 1
                    self.stats['parse_errors'] += 1
            
            if count > 0:
                print(f"✓ Parsed {count} {source_name} events from {file_path.name} ({errors} errors)")
        
        except Exception as e:
            logger.error(f"Error reading {file_path.name}: {e}")
    
    def _parse_generic_csv_file(self, file_path: Path):
        """Parse a generic CSV file (Web Proxy format)"""
        count = 0
        errors = 0
        try:
            with open(file_path, 'r', newline='', encoding='utf-8', errors='ignore') as f:
                reader = csv.DictReader(f)
                for line_num, row in enumerate(reader, 2):
                    try:
                        event = WebProxyParser.parse(row)
                        if event:
                            self.events.append(event)
                            count += 1
                            self.stats['total_parsed'] += 1
                            self._update_stats(event)
                    except Exception as e:
                        errors += 1
                        self.stats['parse_errors'] += 1
            
            if count > 0:
                print(f"✓ Parsed {count} Web Proxy events from {file_path.name} ({errors} errors)")
        
        except Exception as e:
            logger.error(f"Error reading {file_path.name}: {e}")
    
    def _parse_pcap_file(self, file_path: Path):
        """Parse PCAP file"""
        try:
            from pcap_parser import PCAPParser
            
            events = PCAPParser.parse_pcap_file(file_path)
            count = len(events)
            
            for event in events:
                self.events.append(event)
                self.stats['total_parsed'] += 1
                self._update_stats(event)
            
            if count > 0:
                print(f"✓ Parsed {count} network events from {file_path.name}")
        
        except ImportError:
            logger.warning("PCAP parser not available. Install scapy: pip install scapy")
        except Exception as e:
            logger.error(f"Error parsing PCAP file {file_path.name}: {e}")
    
    def _parse_firewall_logs(self):
        """Parse firewall logs (CEF format)"""
        log_file = self.log_directory / "firewall_logs.log"
        if not log_file.exists():
            logger.debug(f"Firewall log file not found: {log_file}")
            return
        
        count = 0
        errors = 0
        try:
            with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    try:
                        line = line.strip()
                        if not line or line.startswith('#'):  # Skip empty lines and comments
                            continue
                        
                        event = CEFParser.parse(line)
                        if event:
                            self.events.append(event)
                            count += 1
                            self.stats['total_parsed'] += 1
                            self._update_stats(event)
                        else:
                            self.stats['parse_errors'] += 1
                            errors += 1
                    except Exception as e:
                        logger.warning(f"Error parsing firewall log line {line_num}: {e}")
                        self.stats['parse_errors'] += 1
                        errors += 1
        except Exception as e:
            logger.error(f"Error reading firewall log file: {e}")
            return
        
        print(f"✓ Parsed {count} firewall events ({errors} errors)")
    
    def _parse_windows_security_logs(self):
        """Parse Windows Security logs (JSON format)"""
        log_file = self.log_directory / "windows_security.json"
        if not log_file.exists():
            logger.debug(f"Windows Security log file not found: {log_file}")
            return
        
        count = 0
        errors = 0
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                try:
                    logs = json.load(f)
                except json.JSONDecodeError as e:
                    logger.error(f"Invalid JSON in Windows Security logs: {e}")
                    return
            
            if not isinstance(logs, list):
                logger.error("Windows Security logs must be a JSON array")
                return
            
            for idx, log_entry in enumerate(logs):
                try:
                    if not isinstance(log_entry, dict):
                        logger.warning(f"Skipping non-dict entry at index {idx}")
                        self.stats['parse_errors'] += 1
                        errors += 1
                        continue
                    
                    event = WindowsSecurityParser.parse(log_entry)
                    if event:
                        self.events.append(event)
                        count += 1
                        self.stats['total_parsed'] += 1
                        self._update_stats(event)
                    else:
                        self.stats['parse_errors'] += 1
                        errors += 1
                except Exception as e:
                    logger.warning(f"Error parsing Windows log entry {idx}: {e}")
                    self.stats['parse_errors'] += 1
                    errors += 1
        except Exception as e:
            logger.error(f"Error reading Windows Security log file: {e}")
            return
        
        print(f"✓ Parsed {count} Windows Security events ({errors} errors)")
    
    def _parse_dns_logs(self):
        """Parse DNS logs (JSON format)"""
        log_file = self.log_directory / "dns_logs.json"
        if not log_file.exists():
            logger.debug(f"DNS log file not found: {log_file}")
            return
        
        count = 0
        errors = 0
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                try:
                    logs = json.load(f)
                except json.JSONDecodeError as e:
                    logger.error(f"Invalid JSON in DNS logs: {e}")
                    return
            
            if not isinstance(logs, list):
                logger.error("DNS logs must be a JSON array")
                return
            
            for idx, log_entry in enumerate(logs):
                try:
                    if not isinstance(log_entry, dict):
                        logger.warning(f"Skipping non-dict entry at index {idx}")
                        self.stats['parse_errors'] += 1
                        errors += 1
                        continue
                    
                    event = DNSParser.parse(log_entry)
                    if event:
                        self.events.append(event)
                        count += 1
                        self.stats['total_parsed'] += 1
                        self._update_stats(event)
                    else:
                        self.stats['parse_errors'] += 1
                        errors += 1
                except Exception as e:
                    logger.warning(f"Error parsing DNS log entry {idx}: {e}")
                    self.stats['parse_errors'] += 1
                    errors += 1
        except Exception as e:
            logger.error(f"Error reading DNS log file: {e}")
            return
        
        print(f"✓ Parsed {count} DNS events ({errors} errors)")
    
    def _parse_web_proxy_logs(self):
        """Parse Web Proxy logs (CSV format)"""
        log_file = self.log_directory / "web_proxy_logs.csv"
        if not log_file.exists():
            logger.debug(f"Web Proxy log file not found: {log_file}")
            return
        
        count = 0
        errors = 0
        try:
            with open(log_file, 'r', newline='', encoding='utf-8', errors='ignore') as f:
                try:
                    reader = csv.DictReader(f)
                    for line_num, row in enumerate(reader, 2):  # Start at 2 (header is line 1)
                        try:
                            event = WebProxyParser.parse(row)
                            if event:
                                self.events.append(event)
                                count += 1
                                self.stats['total_parsed'] += 1
                                self._update_stats(event)
                            else:
                                self.stats['parse_errors'] += 1
                                errors += 1
                        except Exception as e:
                            logger.warning(f"Error parsing Web Proxy log line {line_num}: {e}")
                            self.stats['parse_errors'] += 1
                            errors += 1
                except csv.Error as e:
                    logger.error(f"CSV parsing error: {e}")
                    return
        except Exception as e:
            logger.error(f"Error reading Web Proxy log file: {e}")
            return
        
        print(f"✓ Parsed {count} Web Proxy events ({errors} errors)")
    
    def _parse_edr_logs(self):
        """Parse EDR logs (JSON format)"""
        log_file = self.log_directory / "edr_logs.json"
        if not log_file.exists():
            logger.debug(f"EDR log file not found: {log_file}")
            return
        
        count = 0
        errors = 0
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                try:
                    logs = json.load(f)
                except json.JSONDecodeError as e:
                    logger.error(f"Invalid JSON in EDR logs: {e}")
                    return
            
            if not isinstance(logs, list):
                logger.error("EDR logs must be a JSON array")
                return
            
            for idx, log_entry in enumerate(logs):
                try:
                    if not isinstance(log_entry, dict):
                        logger.warning(f"Skipping non-dict entry at index {idx}")
                        self.stats['parse_errors'] += 1
                        errors += 1
                        continue
                    
                    event = EDRParser.parse(log_entry)
                    if event:
                        self.events.append(event)
                        count += 1
                        self.stats['total_parsed'] += 1
                        self._update_stats(event)
                    else:
                        self.stats['parse_errors'] += 1
                        errors += 1
                except Exception as e:
                    logger.warning(f"Error parsing EDR log entry {idx}: {e}")
                    self.stats['parse_errors'] += 1
                    errors += 1
        except Exception as e:
            logger.error(f"Error reading EDR log file: {e}")
            return
        
        print(f"✓ Parsed {count} EDR events ({errors} errors)")
    
    def _update_stats(self, event: NormalizedEvent):
        """Update parsing statistics"""
        source_name = event.source.value
        self.stats['by_source'][source_name] = \
            self.stats['by_source'].get(source_name, 0) + 1
        self.stats['by_severity'][event.severity] += 1
    
    def _print_stats(self):
        """Print parsing statistics"""
        print(f"\n{'='*60}")
        print("📊 PARSING STATISTICS")
        print(f"{'='*60}")
        print(f"Total Events Parsed: {self.stats['total_parsed']}")
        print(f"Parse Errors: {self.stats['parse_errors']}")
        print(f"\nBy Source:")
        for source, count in self.stats['by_source'].items():
            print(f"  • {source.replace('_', ' ').title()}: {count}")
        print(f"\nBy Severity:")
        for severity, count in self.stats['by_severity'].items():
            print(f"  • {severity}: {count}")
        print(f"{'='*60}\n")
    
    def export_normalized_events(self, output_file: str = "normalized_events.json"):
        """Export normalized events to JSON"""
        output_path = self.log_directory.parent / output_file
        
        with open(output_path, 'w') as f:
            json.dump(
                [event.to_dict() for event in self.events],
                f,
                indent=2
            )
        
        print(f"✅ Normalized events exported to: {output_path}")
    
    def get_events_by_severity(self, severity: str) -> List[NormalizedEvent]:
        """Filter events by severity"""
        return [e for e in self.events if e.severity == severity]
    
    def get_events_by_source(self, source: LogSource) -> List[NormalizedEvent]:
        """Filter events by source"""
        return [e for e in self.events if e.source == source]
    
    def get_events_in_timerange(self, start: datetime, end: datetime) -> List[NormalizedEvent]:
        """Get events within a time range"""
        return [e for e in self.events if start <= e.timestamp <= end]

def main():
    """Test the parser"""
    parser = UniversalLogParser()
    events = parser.parse_all_logs()
    
    # Export normalized events
    parser.export_normalized_events()
    
    # Show sample events
    print("\n📋 Sample Normalized Events:\n")
    for event in events[:5]:
        print(f"Time: {event.timestamp}")
        print(f"Source: {event.source.value}")
        print(f"Type: {event.event_type.value}")
        print(f"Severity: {event.severity}")
        print(f"Details: {event.action or event.process or event.domain}")
        print("-" * 60)

if __name__ == "__main__":
    main()
