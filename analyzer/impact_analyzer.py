"""
Impact Assessment & Analysis Tools
Calculates attack impact, identifies patient zero, extracts critical events, generates IOCs
"""

from typing import List, Dict, Set, Optional
from collections import defaultdict, Counter
from datetime import datetime

from log_parser import NormalizedEvent


class ImpactAssessor:
    """Calculates attack impact metrics"""
    
    @staticmethod
    def assess_impact(events: List[NormalizedEvent]) -> Dict:
        """Calculate comprehensive impact assessment"""
        
        # Identify affected assets
        compromised_hosts = ImpactAssessor._identify_compromised_hosts(events)
        data_exfiltrated = ImpactAssessor._calculate_data_exfiltration(events)
        
        # Calculate severity score
        severity_score = ImpactAssessor._calculate_severity_score(events, compromised_hosts)
        
        # Count attack types
        attack_types = ImpactAssessor._categorize_attacks(events)
        
        return {
            'compromised_hosts': list(compromised_hosts),
            'total_compromised': len(compromised_hosts),
            'data_exfiltrated_mb': data_exfiltrated,
            'severity_score': severity_score,
            'severity_level': ImpactAssessor._score_to_level(severity_score),
            'attack_types': attack_types,
            'total_events': len(events),
            'critical_events': sum(1 for e in events if e.severity == 'critical'),
            'high_events': sum(1 for e in events if e.severity == 'high')
        }
    
    @staticmethod
    def _identify_compromised_hosts(events: List[NormalizedEvent]) -> Set[str]:
        """Identify compromised hosts"""
        compromised = set()
        
        for event in events:
            # High/critical severity internal hosts
            if event.severity.lower() in ['high', 'critical']:
                # Check host field (from EDR logs)
                if event.host and ImpactAssessor._is_internal(event.host):
                    compromised.add(event.host)
                # Check source/dest IPs
                if event.source_ip and ImpactAssessor._is_internal(event.source_ip):
                    compromised.add(event.source_ip)
                if event.dest_ip and ImpactAssessor._is_internal(event.dest_ip):
                    compromised.add(event.dest_ip)
            
            # Hosts with malicious processes
            if event.process and 'mimikatz' in event.process.lower():
                if event.host:
                    compromised.add(event.host)
                elif event.source_ip:
                    compromised.add(event.source_ip)
        
        return compromised
    
    @staticmethod
    def _calculate_data_exfiltration(events: List[NormalizedEvent]) -> float:
        """Estimate data exfiltration volume"""
        total_bytes = 0
        
        for event in events:
            # Look for outbound transfers
            if event.bytes_sent and event.dest_ip:
                if not ImpactAssessor._is_internal(event.dest_ip):
                    total_bytes += event.bytes_sent
        
        return round(total_bytes / (1024 * 1024), 2)  # Convert to MB
    
    @staticmethod
    def _calculate_severity_score(events: List[NormalizedEvent], 
                                  compromised_hosts: Set[str]) -> float:
        """Calculate severity score (0-100)"""
        score = 0.0
        
        # Event severity contribution (max 40 points)
        critical_count = sum(1 for e in events if e.severity == 'critical')
        high_count = sum(1 for e in events if e.severity == 'high')
        score += min(40, (critical_count * 2) + high_count)
        
        # Compromised hosts (max 30 points)
        score += min(30, len(compromised_hosts) * 10)
        
        # Attack diversity (max 20 points)
        unique_attacks = len(set(e.action for e in events if e.action))
        score += min(20, unique_attacks * 2)
        
        # Duration (max 10 points)
        if len(events) > 1:
            duration_hours = (events[-1].timestamp - events[0].timestamp).total_seconds() / 3600
            if duration_hours > 24:
                score += 10
            elif duration_hours > 6:
                score += 5
        
        return min(100, round(score, 1))
    
    @staticmethod
    def _score_to_level(score: float) -> str:
        """Convert score to severity level"""
        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        else:
            return "LOW"
    
    @staticmethod
    def _categorize_attacks(events: List[NormalizedEvent]) -> Dict[str, int]:
        """Categorize types of attacks"""
        categories = defaultdict(int)
        
        for event in events:
            if event.command_line:
                cmd = event.command_line.lower()
                if 'mimikatz' in cmd or 'lsass' in cmd:
                    categories['Credential Theft'] += 1
                elif 'powershell' in cmd and ('-enc' in cmd or '-encoded' in cmd):
                    categories['Obfuscated Execution'] += 1
                elif 'psexec' in cmd or 'wmic' in cmd:
                    categories['Lateral Movement'] += 1
            
            if event.domain and len(event.domain) > 40:
                categories['DNS Tunneling'] += 1
            
            if event.action and 'block' in event.action.lower():
                categories['Blocked Attacks'] += 1
        
        return dict(categories)
    
    @staticmethod
    def _is_internal(ip: str) -> bool:
        """Check if IP is internal"""
        internal_prefixes = ['10.', '172.16.', '192.168.', '127.']
        return any(ip.startswith(prefix) for prefix in internal_prefixes)


class PatientZeroDetector:
    """Identifies the first compromised host"""
    
    @staticmethod
    def identify_patient_zero(events: List[NormalizedEvent]) -> Optional[Dict]:
        """Identify patient zero (first compromised host)"""
        
        # Sort events chronologically
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        
        # Find first high-severity internal event
        for event in sorted_events:
            if event.severity in ['high', 'critical']:
                if event.dest_ip and PatientZeroDetector._is_internal(event.dest_ip):
                    return {
                        'host': event.dest_ip,
                        'timestamp': event.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        'attack_vector': event.action or 'Unknown',
                        'attacker_ip': event.source_ip,
                        'description': PatientZeroDetector._describe_initial_compromise(event)
                    }
                elif event.source_ip and PatientZeroDetector._is_internal(event.source_ip):
                    return {
                        'host': event.source_ip,
                        'timestamp': event.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        'attack_vector': event.action or 'Unknown',
                        'attacker_ip': event.dest_ip if event.dest_ip else 'Unknown',
                        'description': PatientZeroDetector._describe_initial_compromise(event)
                    }
        
        return None
    
    @staticmethod
    def _describe_initial_compromise(event: NormalizedEvent) -> str:
        """Describe how host was compromised"""
        if event.command_line:
            return f"Malicious command execution: {event.command_line[:100]}"
        elif event.domain:
            return f"Suspicious DNS query: {event.domain}"
        elif event.action:
            return event.action
        else:
            return "Initial compromise detected"
    
    @staticmethod
    def _is_internal(ip: str) -> bool:
        internal_prefixes = ['10.', '172.16.', '192.168.', '127.']
        return any(ip.startswith(prefix) for prefix in internal_prefixes)


class CriticalEventExtractor:
    """Extracts most critical events from large event set"""
    
    @staticmethod
    def extract_critical_events(events: List[NormalizedEvent], 
                               max_events: int = 15) -> List[NormalizedEvent]:
        """Extract most critical events"""
        
        # Score each event
        scored_events = []
        for event in events:
            score = CriticalEventExtractor._score_event(event)
            scored_events.append((score, event))
        
        # Sort by score (descending)
        scored_events.sort(key=lambda x: x[0], reverse=True)
        
        # Return top N events
        return [event for _, event in scored_events[:max_events]]
    
    @staticmethod
    def _score_event(event: NormalizedEvent) -> float:
        """Score event criticality"""
        score = 0.0
        
        # Severity
        severity_scores = {'critical': 10, 'high': 7, 'medium': 4, 'low': 2}
        score += severity_scores.get(event.severity, 0)
        
        # Keywords (high-value indicators)
        high_value_keywords = [
            'mimikatz', 'lsass', 'ntds', 'credential', 'password',
            'psexec', 'wmic', 'lateral', 'exfil', 'c2', 'beacon'
        ]
        
        text_fields = [
            str(event.command_line or '').lower(),
            str(event.process or '').lower(),
            str(event.action or '').lower()
        ]
        
        for keyword in high_value_keywords:
            if any(keyword in field for field in text_fields):
                score += 3
                break
        
        # External connections
        if event.dest_ip and not CriticalEventExtractor._is_internal(event.dest_ip):
            score += 2
        
        # Unusual ports
        unusual_ports = [4444, 5555, 6666, 7777, 8888, 9999]
        if event.dest_port and event.dest_port in unusual_ports:
            score += 3
        
        return score
    
    @staticmethod
    def _is_internal(ip: str) -> bool:
        internal_prefixes = ['10.', '172.16.', '192.168.', '127.']
        return any(ip.startswith(prefix) for prefix in internal_prefixes)


class IOCExtractor:
    """Extracts Indicators of Compromise"""
    
    @staticmethod
    def extract_iocs(events: List[NormalizedEvent]) -> Dict:
        """Extract all IOCs from events"""
        
        iocs = {
            'malicious_ips': set(),
            'c2_domains': set(),
            'malicious_hashes': set(),
            'suspicious_processes': set(),
            'suspicious_files': set(),
            'malicious_urls': set()
        }
        
        for event in events:
            # Only extract from medium+ severity events
            if event.severity not in ['medium', 'high', 'critical']:
                continue
            
            # External IPs
            if event.source_ip and not IOCExtractor._is_internal(event.source_ip):
                iocs['malicious_ips'].add(event.source_ip)
            if event.dest_ip and not IOCExtractor._is_internal(event.dest_ip):
                iocs['malicious_ips'].add(event.dest_ip)
            
            # Suspicious domains
            if event.domain and IOCExtractor._is_suspicious_domain(event.domain):
                iocs['c2_domains'].add(event.domain)
            
            # File hashes
            if hasattr(event, 'file_hash') and event.file_hash:
                iocs['malicious_hashes'].add(event.file_hash)
            
            # Processes
            if event.process and IOCExtractor._is_suspicious_process(event.process):
                iocs['suspicious_processes'].add(event.process)
            
            # Files
            if event.file_path and IOCExtractor._is_suspicious_file(event.file_path):
                iocs['suspicious_files'].add(event.file_path)
        
        # Convert sets to sorted lists
        return {k: sorted(list(v)) for k, v in iocs.items()}
    
    @staticmethod
    def _is_internal(ip: str) -> bool:
        internal_prefixes = ['10.', '172.16.', '192.168.', '127.']
        return any(ip.startswith(prefix) for prefix in internal_prefixes)
    
    @staticmethod
    def _is_suspicious_domain(domain: str) -> bool:
        suspicious_keywords = ['c2', 'malware', 'evil', 'bad', 'pastebin']
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
        
        domain_lower = domain.lower()
        return (any(kw in domain_lower for kw in suspicious_keywords) or
                any(domain_lower.endswith(tld) for tld in suspicious_tlds) or
                len(domain) > 50)
    
    @staticmethod
    def _is_suspicious_process(process: str) -> bool:
        suspicious = ['powershell', 'cmd.exe', 'wmic', 'psexec', 'mimikatz',
                     'procdump', 'rundll32', 'regsvr32']
        process_lower = process.lower()
        return any(susp in process_lower for susp in suspicious)
    
    @staticmethod
    def _is_suspicious_file(file_path: str) -> bool:
        suspicious_paths = ['\\temp\\', '\\appdata\\', '\\programdata\\']
        file_lower = file_path.lower()
        return any(path in file_lower for path in suspicious_paths)


class RecommendationEngine:
    """Generates automated response recommendations"""
    
    @staticmethod
    def generate_recommendations(events: List[NormalizedEvent], 
                                impact: Dict, patient_zero: Optional[Dict],
                                iocs: Dict) -> List[Dict]:
        """Generate prioritized response recommendations"""
        
        recommendations = []
        
        # Isolate compromised hosts
        if impact['compromised_hosts']:
            recommendations.append({
                'priority': 'CRITICAL',
                'action': 'Isolate Compromised Hosts',
                'description': f"Immediately isolate {len(impact['compromised_hosts'])} compromised host(s) from network",
                'hosts': impact['compromised_hosts'][:5],
                'commands': [
                    "# Disable network adapter",
                    "Get-NetAdapter | Disable-NetAdapter -Confirm:$false"
                ]
            })
        
        # Reset credentials
        if any('credential' in str(e.action).lower() or 'mimikatz' in str(e.command_line or '').lower()
               for e in events):
            recommendations.append({
                'priority': 'CRITICAL',
                'action': 'Reset Credentials',
                'description': "Force password reset for all potentially compromised accounts",
                'commands': [
                    "# Reset user password",
                    "Set-ADAccountPassword -Identity <username> -Reset"
                ]
            })
        
        # Block malicious IPs
        if iocs['malicious_ips']:
            recommendations.append({
                'priority': 'HIGH',
                'action': 'Block Malicious IPs',
                'description': f"Block {len(iocs['malicious_ips'])} malicious IP address(es) at firewall",
                'ips': iocs['malicious_ips'][:10],
                'commands': [
                    "# Block IP at Windows Firewall",
                    "New-NetFirewallRule -DisplayName 'Block Malicious IP' -Direction Outbound -Action Block -RemoteAddress <IP>"
                ]
            })
        
        # Block C2 domains
        if iocs['c2_domains']:
            recommendations.append({
                'priority': 'HIGH',
                'action': 'Block C2 Domains',
                'description': f"Block {len(iocs['c2_domains'])} C2 domain(s) at DNS/proxy level",
                'domains': iocs['c2_domains'][:10]
            })
        
        # Terminate malicious processes
        if iocs['suspicious_processes']:
            recommendations.append({
                'priority': 'HIGH',
                'action': 'Terminate Malicious Processes',
                'description': "Kill malicious processes on affected systems",
                'processes': iocs['suspicious_processes'][:5],
                'commands': [
                    "# Terminate process",
                    "Stop-Process -Name <processname> -Force"
                ]
            })
        
        # Collect forensics
        recommendations.append({
            'priority': 'MEDIUM',
            'action': 'Collect Forensic Evidence',
            'description': "Capture memory dumps and disk images for forensic analysis",
            'commands': [
                "# Memory dump",
                "DumpIt.exe /O <output_path>"
            ]
        })
        
        # Review logs
        recommendations.append({
            'priority': 'MEDIUM',
            'action': 'Review Security Logs',
            'description': "Conduct thorough review of all security logs for additional IOCs"
        })
        
        return recommendations
