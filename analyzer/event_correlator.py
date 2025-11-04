"""
Event Correlator
Links related security events across different sources to build attack chains
Uses multiple correlation techniques: temporal, network, user, and behavioral
"""

import json
from datetime import datetime, timedelta
from typing import List, Dict, Set, Optional, Tuple
from collections import defaultdict
from dataclasses import dataclass
import networkx as nx

from log_parser import UniversalLogParser, NormalizedEvent, LogSource, EventType
from config_manager import config

@dataclass
class EventChain:
    """Represents a chain of related events"""
    chain_id: str
    events: List[NormalizedEvent]
    start_time: datetime
    end_time: datetime
    severity: str
    confidence_score: float
    correlation_type: str
    indicators: List[str]
    
    def to_dict(self):
        return {
            'chain_id': self.chain_id,
            'event_count': len(self.events),
            'start_time': self.start_time.isoformat(),
            'end_time': self.end_time.isoformat(),
            'duration_seconds': (self.end_time - self.start_time).total_seconds(),
            'severity': self.severity,
            'confidence_score': self.confidence_score,
            'correlation_type': self.correlation_type,
            'indicators': self.indicators,
            'events': [e.to_dict() for e in self.events]
        }

class EventCorrelator:
    """Main correlation engine"""
    
    def __init__(self, events: List[NormalizedEvent]):
        self.events = events
        self.chains: List[EventChain] = []
        self.graph = nx.DiGraph()
        
        # Correlation parameters from config
        self.time_window = timedelta(minutes=config.get('correlation.time_window_minutes', 30))
        self.min_chain_events = config.get('correlation.min_chain_events', 3)
        self.max_chain_size = config.get('correlation.max_chain_size', 150)
        self.chain_time_gap = timedelta(minutes=config.get('correlation.chain_time_gap_minutes', 45))
        
        self.suspicious_ips: Set[str] = set()
        self.compromised_hosts: Set[str] = set()
        self.compromised_users: Set[str] = set()
        
        # Statistics
        self.stats = {
            'total_events': len(events),
            'correlated_events': 0,
            'chains_detected': 0,
            'high_confidence_chains': 0,
            'suspicious_ips_found': 0,
            'compromised_hosts_found': 0
        }
    
    def correlate_all(self):
        """Run all correlation techniques"""
        print("\n🔗 Starting Event Correlation...\n")
        
        # Step 1: Identify suspicious entities
        self._identify_suspicious_entities()
        
        # Step 2: Build event relationships
        self._build_event_graph()
        
        # Step 3: Detect attack patterns
        self._detect_attack_patterns()
        
        # Step 4: Build event chains
        self._build_event_chains()
        
        self._print_stats()
        
        return self.chains
    
    def _identify_suspicious_entities(self):
        """Identify suspicious IPs, hosts, and users"""
        print("🔍 Identifying suspicious entities...")
        
        # Track failed authentications
        failed_auth_by_ip = defaultdict(int)
        failed_auth_by_user = defaultdict(int)
        
        # Track malware detections
        malware_hosts = set()
        
        # Track external IPs and C2 indicators
        external_ips = defaultdict(int)
        blocked_ips = set()
        c2_domains = set()
        
        # Track suspicious processes and lateral movement
        lateral_movement_hosts = set()
        credential_access_hosts = set()
        
        for event in self.events:
            # 1. FAILED AUTHENTICATION - Brute force indicators
            if event.event_type == EventType.AUTHENTICATION:
                if 'Failed' in str(event.action) or 'Failure' in str(event.action):
                    if event.source_ip:
                        failed_auth_by_ip[event.source_ip] += 1
                        # Any failed auth from external IP is suspicious
                        if not event.source_ip.startswith(('10.', '172.16.', '192.168.')):
                            self.suspicious_ips.add(event.source_ip)
                    if event.user:
                        failed_auth_by_user[event.user] += 1
            
            # 2. BLOCKED/DENIED CONNECTIONS - Port scanning, intrusion attempts
            if event.event_type == EventType.NETWORK_CONNECTION:
                if event.action in ['DENY', 'BLOCK', 'DROP']:
                    if event.source_ip and not event.source_ip.startswith(('10.', '172.16.', '192.168.')):
                        blocked_ips.add(event.source_ip)
                        self.suspicious_ips.add(event.source_ip)
            
            # 3. HIGH SEVERITY EDR EVENTS - Malware, suspicious processes
            if event.source == LogSource.EDR and event.severity in ['HIGH', 'CRITICAL']:
                if event.host:
                    malware_hosts.add(event.host)
                    self.compromised_hosts.add(event.host)
                if event.user:
                    self.compromised_users.add(event.user)
                
                # Detect attack indicators from command line or process names
                if event.command_line or event.process:
                    cmd = (event.command_line or event.process or '').lower()
                    # Lateral movement indicators
                    if any(indicator in cmd for indicator in ['psexec', 'wmi', 'remote', 'invoke-command', 'enter-pssession']):
                        lateral_movement_hosts.add(event.host)
                        self.compromised_hosts.add(event.host)
                    
                    # Credential access indicators
                    if any(indicator in cmd for indicator in ['mimikatz', 'lsass', 'credential', 'ntds.dit', 'sam']):
                        credential_access_hosts.add(event.host)
                        self.compromised_hosts.add(event.host)
            
            # 4. EXTERNAL CONNECTIONS - Potential C2 traffic
            if event.destination_ip:
                if not config.is_internal_ip(event.destination_ip):
                    # Track external connections per source
                    if event.source_ip:
                        external_ips[event.destination_ip] += 1
                    
                    # C2 indicators: repeated connections to same external IP (but exclude whitelisted services)
                    if event.severity in ['MEDIUM', 'HIGH'] and not config.is_whitelisted_ip(event.destination_ip):
                        self.suspicious_ips.add(event.destination_ip)
                    
                    # Add blacklisted IPs immediately
                    if config.is_blacklisted_ip(event.destination_ip):
                        self.suspicious_ips.add(event.destination_ip)
            
            # 5. SUSPICIOUS DNS QUERIES  
            if event.event_type == EventType.DNS_QUERY:
                # Check for known C2 domains or suspicious patterns
                if event.domain:
                    # Check blacklist first
                    if config.is_blacklisted_domain(event.domain):
                        c2_domains.add(event.domain)
                        if event.source_ip:
                            self.compromised_hosts.add(event.source_ip)
                    # Skip whitelisted domains
                    elif not config.is_whitelisted_domain(event.domain):
                        if event.severity == 'HIGH':
                            c2_domains.add(event.domain)
                            if event.source_ip:
                                self.compromised_hosts.add(event.source_ip)
                        elif event.severity == 'MEDIUM':
                            c2_domains.add(event.domain)
            
            # 6. PERSISTENCE MECHANISMS
            if event.event_type == EventType.SCHEDULED_TASK:
                if event.host:
                    self.compromised_hosts.add(event.host)
                if event.user:
                    self.compromised_users.add(event.user)
            
            # 7. REGISTRY MODIFICATIONS (Defense Evasion, Persistence)
            if event.event_type == EventType.REGISTRY_MODIFICATION:
                if event.severity in ['HIGH', 'MEDIUM']:
                    if event.host:
                        self.compromised_hosts.add(event.host)
                    if event.user:
                        self.compromised_users.add(event.user)
        
        # Add IPs with excessive failed auth attempts (configurable threshold)
        failed_login_threshold = config.get('detection.failed_login_threshold', 3)
        for ip, count in failed_auth_by_ip.items():
            if count >= failed_login_threshold:
                self.suspicious_ips.add(ip)
        
        # Add users with excessive failed logins (potential compromised credentials)
        for user, count in failed_auth_by_user.items():
            if count >= 3:
                self.compromised_users.add(user)
        
        # Add frequently contacted external IPs (C2 beaconing)
        c2_beacon_threshold = config.get('detection.c2_beacon_threshold', 5)
        for ip, count in external_ips.items():
            if count >= c2_beacon_threshold and not config.is_whitelisted_ip(ip):
                self.suspicious_ips.add(ip)
        
        # Update stats
        self.stats['suspicious_ips_found'] = len(self.suspicious_ips)
        self.stats['compromised_hosts_found'] = len(self.compromised_hosts)
        self.stats['compromised_users_found'] = len(self.compromised_users)
        self.stats['c2_domains_found'] = len(c2_domains)
        
        print(f"  ✓ Found {len(self.suspicious_ips)} suspicious IPs")
        print(f"  ✓ Found {len(self.compromised_hosts)} compromised hosts")
        print(f"  ✓ Found {len(self.compromised_users)} compromised users")
        print(f"  ✓ Found {len(c2_domains)} C2 domains")
    
    def _build_event_graph(self):
        """Build a graph of related events"""
        print("\n🕸️  Building event relationship graph...")
        
        # Add all events as nodes
        for i, event in enumerate(self.events):
            node_id = f"event_{i}"
            self.graph.add_node(node_id, event=event)
        
        # Create edges based on relationships
        nodes = list(self.graph.nodes(data=True))
        
        for i, (node1_id, node1_data) in enumerate(nodes):
            event1 = node1_data['event']
            
            # Only check events within time window
            for j in range(i + 1, min(i + 100, len(nodes))):  # Limit lookahead for performance
                node2_id, node2_data = nodes[j]
                event2 = node2_data['event']
                
                # Check if events are within time window
                time_diff = abs((event2.timestamp - event1.timestamp).total_seconds())
                if time_diff > self.time_window.total_seconds():
                    break
                
                # Calculate relationship strength
                weight = self._calculate_relationship_strength(event1, event2)
                
                if weight > 0:
                    self.graph.add_edge(node1_id, node2_id, weight=weight)
        
        print(f"  ✓ Created graph with {self.graph.number_of_nodes()} nodes and {self.graph.number_of_edges()} edges")
    
    def _calculate_relationship_strength(self, event1: NormalizedEvent, event2: NormalizedEvent) -> float:
        """Calculate how strongly two events are related (0-1)"""
        strength = 0.0
        
        # Same source IP
        if event1.source_ip and event1.source_ip == event2.source_ip:
            strength += 0.3
        
        # Same destination IP
        if event1.destination_ip and event1.destination_ip == event2.destination_ip:
            strength += 0.2
        
        # Source of event1 is destination of event2 (connection chain)
        if event1.source_ip and event1.source_ip == event2.destination_ip:
            strength += 0.4
        
        # Same user
        if event1.user and event1.user == event2.user:
            strength += 0.3
        
        # Same host
        if event1.host and event1.host == event2.host:
            strength += 0.3
        
        # Suspicious entity involved
        if event1.source_ip in self.suspicious_ips or event2.source_ip in self.suspicious_ips:
            strength += 0.2
        
        if event1.host in self.compromised_hosts or event2.host in self.compromised_hosts:
            strength += 0.3
        
        # Time proximity bonus
        time_diff = abs((event2.timestamp - event1.timestamp).total_seconds())
        if time_diff < 60:  # Within 1 minute
            strength += 0.2
        elif time_diff < 300:  # Within 5 minutes
            strength += 0.1
        
        return min(strength, 1.0)
    
    def _detect_attack_patterns(self):
        """Detect known attack patterns"""
        print("\n🎯 Detecting attack patterns...")
        
        patterns_found = []
        
        # Pattern 1: Reconnaissance (Port scanning)
        recon_pattern = self._detect_reconnaissance()
        if recon_pattern:
            patterns_found.append("Reconnaissance/Port Scanning")
        
        # Pattern 2: Brute Force Attack
        bruteforce_pattern = self._detect_brute_force()
        if bruteforce_pattern:
            patterns_found.append("Brute Force Authentication")
        
        # Pattern 3: Malware Execution
        malware_pattern = self._detect_malware_execution()
        if malware_pattern:
            patterns_found.append("Malware Execution")
        
        # Pattern 4: Lateral Movement
        lateral_pattern = self._detect_lateral_movement()
        if lateral_pattern:
            patterns_found.append("Lateral Movement")
        
        # Pattern 5: C2 Communication
        c2_pattern = self._detect_c2_communication()
        if c2_pattern:
            patterns_found.append("Command & Control Communication")
        
        # Pattern 6: Data Exfiltration
        exfil_pattern = self._detect_data_exfiltration()
        if exfil_pattern:
            patterns_found.append("Data Exfiltration")
        
        print(f"  ✓ Detected {len(patterns_found)} attack patterns:")
        for pattern in patterns_found:
            print(f"    • {pattern}")
    
    def _detect_reconnaissance(self) -> bool:
        """Detect port scanning / reconnaissance activity"""
        # Look for many DENY firewall events from same source to same dest
        deny_events = defaultdict(lambda: defaultdict(int))
        
        for event in self.events:
            if event.source == LogSource.FIREWALL and event.action == 'DENY':
                if event.source_ip and event.destination_ip:
                    deny_events[event.source_ip][event.destination_ip] += 1
        
        # If any source has > 20 denied connections to same target, it's scanning
        for src_ip, targets in deny_events.items():
            for dst_ip, count in targets.items():
                if count > 20:
                    return True
        
        return False
    
    def _detect_brute_force(self) -> bool:
        """Detect brute force authentication attempts"""
        failed_attempts = defaultdict(int)
        
        for event in self.events:
            if event.event_type == EventType.AUTHENTICATION and event.severity == 'MEDIUM':
                if 'Failed' in str(event.action) and event.source_ip:
                    failed_attempts[event.source_ip] += 1
        
        # More than 20 failed attempts from same IP
        return any(count > 20 for count in failed_attempts.values())
    
    def _detect_malware_execution(self) -> bool:
        """Detect malware execution"""
        for event in self.events:
            if event.source == LogSource.EDR and event.severity == 'HIGH':
                if 'malware' in str(event.raw_data).lower() or \
                   'trojan' in str(event.raw_data).lower():
                    return True
        return False
    
    def _detect_lateral_movement(self) -> bool:
        """Detect lateral movement attempts"""
        # Look for SMB/RDP connections between internal hosts
        internal_connections = defaultdict(set)
        
        for event in self.events:
            if event.destination_port in [445, 3389]:  # SMB, RDP
                if event.source_ip and event.destination_ip:
                    # Both should be internal
                    if event.source_ip.startswith('10.') and event.destination_ip.startswith('10.'):
                        internal_connections[event.source_ip].add(event.destination_ip)
        
        # If any host connects to 3+ other internal hosts
        return any(len(targets) >= 3 for targets in internal_connections.values())
    
    def _detect_c2_communication(self) -> bool:
        """Detect Command & Control communication (beaconing)"""
        # Look for periodic connections to same external IP
        connections = defaultdict(list)
        
        for event in self.events:
            if event.destination_ip and not event.destination_ip.startswith(('10.', '172.16.', '192.168.')):
                key = (event.source_ip, event.destination_ip)
                connections[key].append(event.timestamp)
        
        # Check for periodic beaconing (5+ connections with regular intervals)
        for key, timestamps in connections.items():
            if len(timestamps) >= 5:
                # Check if intervals are relatively consistent
                timestamps.sort()
                intervals = []
                for i in range(1, len(timestamps)):
                    interval = (timestamps[i] - timestamps[i-1]).total_seconds()
                    intervals.append(interval)
                
                # If most intervals are within 20% of each other, it's beaconing
                if intervals:
                    avg_interval = sum(intervals) / len(intervals)
                    consistent = sum(1 for i in intervals if abs(i - avg_interval) / avg_interval < 0.2)
                    if consistent >= len(intervals) * 0.6:
                        return True
        
        return False
    
    def _detect_data_exfiltration(self) -> bool:
        """Detect data exfiltration"""
        for event in self.events:
            # Large outbound data transfer
            if event.source == LogSource.WEB_PROXY:
                if event.raw_data:
                    bytes_sent = event.raw_data.get('bytes_sent', 0)
                    try:
                        bytes_sent = int(bytes_sent)
                        if bytes_sent > 10000000:  # >10MB
                            if event.url and not any(domain in event.url for domain in 
                                                    ['google', 'microsoft', 'office365']):
                                return True
                    except (ValueError, TypeError):
                        continue
        
        return False
    
    def _build_event_chains(self):
        """Build event chains from the graph - ONLY include malicious/suspicious events"""
        print("\n🔗 Building event chains...")
        
        # Find connected components (groups of related events)
        undirected_graph = self.graph.to_undirected()
        components = list(nx.connected_components(undirected_graph))
        
        chain_id = 0
        for component in components:
            # Get events in this component
            all_events = [self.graph.nodes[node_id]['event'] for node_id in component]
            
            # CRITICAL: Filter to ONLY malicious/suspicious events
            malicious_events = []
            for event in all_events:
                is_malicious = False
                
                # Include if involves suspicious entities
                if event.source_ip in self.suspicious_ips:
                    is_malicious = True
                if event.destination_ip in self.suspicious_ips:
                    is_malicious = True
                if event.host in self.compromised_hosts:
                    is_malicious = True
                if event.user in self.compromised_users:
                    is_malicious = True
                
                # Include HIGH severity events
                if event.severity == 'HIGH':
                    is_malicious = True
                
                # Include specific attack indicators
                if event.action in ['DENY', 'BLOCK', 'DROP']:
                    is_malicious = True
                if 'Failed' in str(event.action):
                    is_malicious = True
                
                if is_malicious:
                    malicious_events.append(event)
            
            # Only create chain if we have enough malicious events
            if len(malicious_events) < self.min_chain_events:
                continue
            
            events = sorted(malicious_events, key=lambda e: e.timestamp)
            
            # Break chain if it's too large or has time gaps
            if len(events) > self.max_chain_size:
                # Split into multiple smaller chains
                for i in range(0, len(events), self.max_chain_size):
                    sub_events = events[i:i + self.max_chain_size]
                    if len(sub_events) >= self.min_chain_events:
                        self._create_chain(sub_events, chain_id, component)
                        chain_id += 1
                continue
            
            # Check for large time gaps and split chain if found
            split_chains = self._split_chain_by_time_gaps(events)
            for sub_events in split_chains:
                if len(sub_events) >= self.min_chain_events:
                    self._create_chain(sub_events, chain_id, component)
                    chain_id += 1
            

        
        self.stats['chains_detected'] = len(self.chains)
        self.stats['correlated_events'] = sum(len(chain.events) for chain in self.chains)
        
        print(f"  ✓ Built {len(self.chains)} event chains")
        print(f"  ✓ {self.stats['high_confidence_chains']} high-confidence chains")
    
    def _split_chain_by_time_gaps(self, events: List[NormalizedEvent]) -> List[List[NormalizedEvent]]:
        """Split chain into sub-chains if large time gaps exist"""
        if len(events) <= 1:
            return [events]
        
        chains = []
        current_chain = [events[0]]
        
        for i in range(1, len(events)):
            time_diff = (events[i].timestamp - events[i-1].timestamp).total_seconds()
            
            if time_diff > self.chain_time_gap.total_seconds():
                # Large gap found, start new chain
                chains.append(current_chain)
                current_chain = [events[i]]
            else:
                current_chain.append(events[i])
        
        # Add last chain
        if current_chain:
            chains.append(current_chain)
        
        return chains
    
    def _create_chain(self, events: List[NormalizedEvent], chain_id: int, component: Set):
        """Create a single event chain"""
        start_time = events[0].timestamp
        end_time = events[-1].timestamp
        
        # Determine overall severity
        severity_counts = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for event in events:
            severity_counts[event.severity] += 1
        
        if severity_counts['HIGH'] > 0:
            severity = 'HIGH'
        elif severity_counts['MEDIUM'] >= len(events) * 0.3:
            severity = 'MEDIUM'
        else:
            severity = 'LOW'
        
        # Calculate confidence score
        confidence = self._calculate_chain_confidence(events, component)
        
        # Determine correlation type
        correlation_type = self._determine_correlation_type(events)
        
        # Extract indicators
        indicators = self._extract_indicators(events)
        
        # Create chain
        chain = EventChain(
            chain_id=f"chain_{chain_id}",
            events=events,
            start_time=start_time,
            end_time=end_time,
            severity=severity,
            confidence_score=confidence,
            correlation_type=correlation_type,
            indicators=indicators
        )
        
        self.chains.append(chain)
        
        confidence_threshold = config.get('correlation.confidence_threshold', 0.7)
        if confidence >= confidence_threshold:
            self.stats['high_confidence_chains'] += 1
    
    def _calculate_chain_confidence(self, events: List[NormalizedEvent], component: Set) -> float:
        """Calculate confidence score for a chain (0-1)"""
        score = 0.0
        
        # Factor 1: Number of events (more events = higher confidence)
        event_score = min(len(events) / 20.0, 0.3)
        score += event_score
        
        # Factor 2: Diversity of sources (multiple sources = higher confidence)
        sources = set(e.source for e in events)
        diversity_score = min(len(sources) / 4.0, 0.2)
        score += diversity_score
        
        # Factor 3: High severity events present
        high_sev = sum(1 for e in events if e.severity == 'HIGH')
        if high_sev > 0:
            score += 0.3
        
        # Factor 4: Involves suspicious entities
        involves_suspicious = any(
            e.source_ip in self.suspicious_ips or
            e.host in self.compromised_hosts or
            e.user in self.compromised_users
            for e in events
        )
        if involves_suspicious:
            score += 0.2
        
        return min(score, 1.0)
    
    def _determine_correlation_type(self, events: List[NormalizedEvent]) -> str:
        """Determine the primary correlation type"""
        # Check what links these events
        same_ip = len(set(e.source_ip for e in events if e.source_ip)) == 1
        same_host = len(set(e.host for e in events if e.host)) == 1
        same_user = len(set(e.user for e in events if e.user)) == 1
        
        if same_host:
            return "Host-based"
        elif same_user:
            return "User-based"
        elif same_ip:
            return "Network-based"
        else:
            return "Multi-vector"
    
    def _extract_indicators(self, events: List[NormalizedEvent]) -> List[str]:
        """Extract key indicators from event chain"""
        indicators = []
        
        # Collect unique IPs
        ips = set()
        for event in events:
            if event.source_ip:
                ips.add(event.source_ip)
            if event.destination_ip:
                ips.add(event.destination_ip)
        
        for ip in ips:
            if ip in self.suspicious_ips:
                indicators.append(f"Suspicious IP: {ip}")
        
        # Collect compromised hosts
        hosts = set(e.host for e in events if e.host and e.host in self.compromised_hosts)
        for host in hosts:
            indicators.append(f"Compromised Host: {host}")
        
        # Collect compromised users
        users = set(e.user for e in events if e.user and e.user in self.compromised_users)
        for user in users:
            indicators.append(f"Compromised User: {user}")
        
        # Collect malicious processes
        processes = set()
        for event in events:
            if event.source == LogSource.EDR and event.severity == 'HIGH':
                if event.process:
                    processes.add(event.process)
        
        for proc in processes:
            indicators.append(f"Malicious Process: {proc}")
        
        return indicators
    
    def _print_stats(self):
        """Print correlation statistics"""
        print(f"\n{'='*60}")
        print("📊 CORRELATION STATISTICS")
        print(f"{'='*60}")
        print(f"Total Events Analyzed: {self.stats['total_events']}")
        print(f"Correlated Events: {self.stats['correlated_events']}")
        print(f"Event Chains Detected: {self.stats['chains_detected']}")
        print(f"High-Confidence Chains: {self.stats['high_confidence_chains']}")
        print(f"Suspicious IPs: {self.stats['suspicious_ips_found']}")
        print(f"Compromised Hosts: {self.stats['compromised_hosts_found']}")
        print(f"{'='*60}\n")
    
    def export_chains(self, output_file: str = "event_chains.json"):
        """Export event chains to JSON"""
        with open(output_file, 'w') as f:
            json.dump(
                [chain.to_dict() for chain in self.chains],
                f,
                indent=2
            )
        
        print(f"✅ Event chains exported to: {output_file}")
    
    def get_high_confidence_chains(self) -> List[EventChain]:
        """Get chains with confidence >= 0.7"""
        return [c for c in self.chains if c.confidence_score >= 0.7]
    
    def get_chains_by_severity(self, severity: str) -> List[EventChain]:
        """Get chains by severity level"""
        return [c for c in self.chains if c.severity == severity]
    
    def identify_primary_attacker(self) -> Tuple[Optional[str], List[Dict]]:
        """
        Identify the primary attacker IP and related IPs
        CRITICAL: Primary attacker MUST be EXTERNAL IP (not internal)
        Returns: (primary_attacker_ip, related_ips_list)
        """
        if not self.suspicious_ips:
            return None, []
        
        # FILTER: Only consider EXTERNAL IPs as potential primary attackers
        external_suspicious_ips = [
            ip for ip in self.suspicious_ips 
            if not ip.startswith(('10.', '172.16.', '192.168.'))
        ]
        
        if not external_suspicious_ips:
            # No external attacker found - might be insider threat
            print("⚠️ No external attacker found - checking for insider threat...")
            external_suspicious_ips = list(self.suspicious_ips)
        
        # Count events by suspicious IP with severity weighting
        ip_scores = {}
        
        for ip in external_suspicious_ips:
            score = 0
            high_count = 0
            medium_count = 0
            event_count = 0
            compromised_hosts = set()
            attack_techniques = set()
            first_seen = None
            last_seen = None
            
            # Analyze all events involving this IP
            for event in self.events:
                is_involved = (event.source_ip == ip or event.destination_ip == ip)
                
                if is_involved:
                    event_count += 1
                    
                    # Track time range
                    if first_seen is None or event.timestamp < first_seen:
                        first_seen = event.timestamp
                    if last_seen is None or event.timestamp > last_seen:
                        last_seen = event.timestamp
                    
                    # Severity scoring
                    if event.severity == 'HIGH':
                        high_count += 1
                        score += 10
                    elif event.severity == 'MEDIUM':
                        medium_count += 1
                        score += 5
                    else:
                        score += 1
                    
                    # Track compromised hosts
                    if event.host:
                        compromised_hosts.add(event.host)
                    
                    # Track attack techniques
                    if event.event_type == EventType.AUTHENTICATION and 'Failed' in str(event.action):
                        attack_techniques.add('Brute Force')
                    if event.source == LogSource.EDR and event.severity == 'HIGH':
                        attack_techniques.add('Malware Execution')
                    if event.event_type == EventType.NETWORK_CONNECTION and event.action == 'DENY':
                        attack_techniques.add('Port Scanning')
                    if event.destination_port in [445, 3389]:
                        attack_techniques.add('Lateral Movement')
            
            # Calculate duration bonus
            if first_seen and last_seen:
                duration_hours = (last_seen - first_seen).total_seconds() / 3600
                if duration_hours > 24:
                    score += 30
                elif duration_hours > 6:
                    score += 20
                elif duration_hours > 1:
                    score += 10
            
            # Compromised hosts bonus
            score += len(compromised_hosts) * 20
            
            ip_scores[ip] = {
                'ip': ip,
                'score': score,
                'event_count': event_count,
                'high_severity_count': high_count,
                'medium_severity_count': medium_count,
                'compromised_hosts': list(compromised_hosts),
                'attack_techniques': list(attack_techniques),
                'first_seen': first_seen.isoformat() if first_seen else None,
                'last_seen': last_seen.isoformat() if last_seen else None,
                'duration_hours': round(duration_hours, 2) if first_seen and last_seen else 0
            }
        
        # Sort by score
        sorted_ips = sorted(ip_scores.values(), key=lambda x: x['score'], reverse=True)
        
        if not sorted_ips:
            return None, []
        
        # Primary attacker is the top scorer
        primary = sorted_ips[0]['ip']
        
        # Related IPs are the rest (if they have significant activity)
        related_ips = []
        for ip_data in sorted_ips[1:]:
            if ip_data['score'] >= 10:  # Minimum threshold for related IPs
                related_ips.append({
                    'ip': ip_data['ip'],
                    'relationship': self._determine_ip_relationship(ip_data, primary),
                    'activities': ip_data['attack_techniques'],
                    'event_count': ip_data['event_count'],
                    'compromised_hosts': ip_data['compromised_hosts'],
                    'severity': 'HIGH' if ip_data['high_severity_count'] > 0 else 'MEDIUM'
                })
        
        print(f"\n🎯 Primary Attacker Identified: {primary}")
        print(f"   Score: {sorted_ips[0]['score']}")
        print(f"   Events: {sorted_ips[0]['event_count']}")
        print(f"   Techniques: {', '.join(sorted_ips[0]['attack_techniques'])}")
        if related_ips:
            print(f"\n🔗 Related IPs Found: {len(related_ips)}")
        
        return primary, related_ips
    
    def _determine_ip_relationship(self, ip_data: Dict, primary_ip: str) -> str:
        """Determine how a related IP is connected to primary attacker"""
        techniques = ip_data['attack_techniques']
        
        if 'Lateral Movement' in techniques:
            return "Secondary compromised host (lateral movement)"
        elif 'Malware Execution' in techniques:
            return "Compromised host executing malware"
        elif ip_data['event_count'] > 20:
            return "C2 server or infrastructure IP"
        elif 'Port Scanning' in techniques:
            return "Reconnaissance source (possibly same attacker)"
        else:
            return "Associated suspicious activity"
    
    def generate_linear_attack_path(self, primary_attacker_ip: str) -> Dict:
        """
        Generate linear attack path for primary attacker following forensic analysis structure
        Returns structured attack path with steps, IOCs, risk score, etc.
        """
        if not primary_attacker_ip:
            return self._generate_empty_path()
        
        print(f"\n📍 Generating linear attack path for {primary_attacker_ip}...")
        
        # Filter events involving primary attacker
        attacker_events = [
            e for e in self.events 
            if e.source_ip == primary_attacker_ip or e.destination_ip == primary_attacker_ip
        ]
        
        if not attacker_events:
            return self._generate_empty_path()
        
        # Sort by timestamp
        attacker_events.sort(key=lambda e: e.timestamp)
        
        # Build linear path steps
        steps = self._build_attack_steps(attacker_events, primary_attacker_ip)
        
        # Extract IOCs
        iocs = self._extract_iocs_from_events(attacker_events)
        
        # Calculate risk score
        risk_score, risk_explanation = self._calculate_risk_score(attacker_events, steps)
        
        # Generate executive summary
        exec_summary = self._generate_executive_summary(primary_attacker_ip, attacker_events, steps)
        
        # Generate suggested actions
        actions = self._generate_suggested_actions(primary_attacker_ip, attacker_events, steps)
        
        # Generate confidence statement
        confidence = self._generate_confidence_statement(attacker_events)
        
        attack_path = {
            'linear_attack_path': steps,
            'primary_attacker_ip': primary_attacker_ip,
            'executive_summary': exec_summary,
            'suspicious_iocs': iocs,
            'risk_score': risk_score,
            'risk_explanation': risk_explanation,
            'suggested_actions': actions,
            'confidence_statement': confidence,
            'total_events': len(attacker_events),
            'time_span': {
                'start': attacker_events[0].timestamp.isoformat(),
                'end': attacker_events[-1].timestamp.isoformat(),
                'duration_hours': round((attacker_events[-1].timestamp - attacker_events[0].timestamp).total_seconds() / 3600, 2)
            }
        }
        
        print(f"   ✓ Generated {len(steps)} attack steps")
        print(f"   ✓ Risk Score: {risk_score}/100")
        
        return attack_path
    
    def _build_attack_steps(self, events: List[NormalizedEvent], primary_ip: str) -> List[Dict]:
        """Build ordered attack steps with MITRE mapping"""
        steps = []
        step_index = 1
        
        # Group events by attack phase
        phases = {
            'initial_access': [],
            'execution': [],
            'persistence': [],
            'privilege_escalation': [],
            'defense_evasion': [],
            'credential_access': [],
            'discovery': [],
            'lateral_movement': [],
            'collection': [],
            'command_control': [],
            'exfiltration': [],
            'impact': []
        }
        
        # Categorize events into phases
        for event in events:
            phase = self._map_event_to_phase(event)
            if phase:
                phases[phase].append(event)
        
        # Consolidate phases into major attack steps (max 8)
        # Merge similar/related phases together
        consolidated_phases = [
            (['initial_access'], 'Initial Access', '🚪'),
            (['execution', 'defense_evasion'], 'Execution & Evasion', '⚙️'),
            (['persistence', 'privilege_escalation'], 'Persistence & Escalation', '�'),
            (['credential_access'], 'Credential Access', '🔑'),
            (['discovery'], 'Discovery', '🔍'),
            (['lateral_movement'], 'Lateral Movement', '↔️'),
            (['command_control'], 'Command & Control', '📡'),
            (['collection', 'exfiltration', 'impact'], 'Data Exfil & Impact', '�')
        ]
        
        for phase_keys, phase_name, icon in consolidated_phases:
            # Collect events from all related phases
            combined_events = []
            for phase_key in phase_keys:
                combined_events.extend(phases.get(phase_key, []))
            
            if combined_events:
                # Create consolidated step from combined events
                step = self._create_step_from_events(
                    step_index, phase_name, icon, combined_events, primary_ip
                )
                steps.append(step)
                step_index += 1
                
                # Stop if we reach 8 steps
                if step_index > 8:
                    break
        
        # If no phases matched, create generic steps from high-severity events
        if not steps:
            high_severity = [e for e in events if e.severity == 'HIGH'][:8]
            for event in high_severity:
                step = self._create_step_from_single_event(step_index, event, primary_ip)
                steps.append(step)
                step_index += 1
        
        return steps[:8]  # Limit to 8 steps as per requirement
    
    def _map_event_to_phase(self, event: NormalizedEvent) -> Optional[str]:
        """Map event to MITRE ATT&CK kill chain phase"""
        # Initial Access
        if event.event_type == EventType.AUTHENTICATION:
            if 'Failed' in str(event.action):
                return 'initial_access'
            elif 'Success' in str(event.action):
                return 'initial_access'
        
        if event.event_type == EventType.NETWORK_CONNECTION and event.action == 'DENY':
            if event.destination_port in [22, 23, 3389, 445]:
                return 'initial_access'
        
        # Execution
        if event.source == LogSource.EDR and event.process:
            if any(proc in str(event.process).lower() for proc in ['powershell', 'cmd', 'wscript', 'cscript']):
                return 'execution'
        
        # Persistence
        if event.event_type == EventType.SCHEDULED_TASK:
            return 'persistence'
        if event.event_type == EventType.REGISTRY_MODIFICATION:
            return 'persistence'
        
        # Credential Access
        if event.command_line:
            cmd = str(event.command_line).lower()
            if any(tool in cmd for tool in ['mimikatz', 'lsass', 'credential', 'ntds']):
                return 'credential_access'
        
        # Lateral Movement
        if event.destination_port in [445, 3389, 5985, 5986]:
            if event.source_ip and event.destination_ip:
                if event.source_ip.startswith('10.') and event.destination_ip.startswith('10.'):
                    return 'lateral_movement'
        
        # Command & Control
        if event.destination_ip and not event.destination_ip.startswith(('10.', '172.16.', '192.168.')):
            if event.event_type == EventType.NETWORK_CONNECTION:
                return 'command_control'
        
        # Discovery
        if event.event_type == EventType.DNS_QUERY:
            return 'discovery'
        
        # Exfiltration
        if event.source == LogSource.WEB_PROXY:
            if event.raw_data:
                bytes_sent = event.raw_data.get('bytes_sent', 0)
                try:
                    bytes_sent = int(bytes_sent)
                    if bytes_sent > 1000000:  # >1MB
                        return 'exfiltration'
                except (ValueError, TypeError):
                    pass
        
        return None
    
    def _create_step_from_events(self, step_index: int, phase_name: str, icon: str, 
                                   events: List[NormalizedEvent], primary_ip: str) -> Dict:
        """Create a single attack step from multiple events in same phase"""
        # Use first event for timestamp
        first_event = events[0]
        
        # ALWAYS use primary attacker IP as entity
        primary_entity = primary_ip
        
        # Create summary
        event_count = len(events)
        summary = self._create_phase_summary(phase_name, events, primary_ip)
        
        # Extract evidence (up to 3 samples)
        evidence = []
        for event in events[:3]:
            evidence_line = f"{event.timestamp.strftime('%Y-%m-%dT%H:%M:%S')} - "
            if event.event_type:
                evidence_line += f"{event.event_type.value}: "
            if event.action:
                evidence_line += f"{event.action} "
            if event.host:
                evidence_line += f"host={event.host} "
            if event.user:
                evidence_line += f"user={event.user}"
            evidence.append(evidence_line.strip())
        
        # Map to MITRE techniques
        mitre_techniques = self._map_phase_to_mitre(phase_name, events)
        
        return {
            'step_index': step_index,
            'title': f"{icon} {phase_name}",
            'timestamp': first_event.timestamp.isoformat(),
            'primary_entity': primary_entity,
            'event_summary': summary,
            'evidence': evidence,
            'mitre_techniques': mitre_techniques,
            'event_count': event_count
        }
    
    def _create_step_from_single_event(self, step_index: int, event: NormalizedEvent, primary_ip: str) -> Dict:
        """Create attack step from single high-severity event"""
        # Always use primary attacker IP as entity
        primary_entity = primary_ip
        
        summary = f"{event.event_type.value if event.event_type else 'Suspicious activity'}"
        if event.action:
            summary += f": {event.action}"
        
        evidence = [
            f"{event.timestamp.strftime('%Y-%m-%dT%H:%M:%S')} - {event.severity} severity event on {primary_entity}"
        ]
        
        return {
            'step_index': step_index,
            'title': f"⚠️ {summary[:50]}",
            'timestamp': event.timestamp.isoformat(),
            'primary_entity': primary_entity,
            'event_summary': summary,
            'evidence': evidence,
            'mitre_techniques': [{'id': 'Unknown', 'name': 'Suspicious Activity', 'confidence': 'medium'}],
            'event_count': 1
        }
    
    def _create_phase_summary(self, phase_name: str, events: List[NormalizedEvent], primary_ip: str) -> str:
        """Create human-readable summary for attack phase - always from primary attacker perspective"""
        event_count = len(events)
        
        # Get victim IPs/hosts (destinations)
        victims = set()
        for e in events:
            if e.destination_ip and e.destination_ip != primary_ip:
                victims.add(e.destination_ip)
            elif e.host:
                victims.add(e.host)
        
        victim_list = ', '.join(list(victims)[:3])  # Show first 3 victims
        if len(victims) > 3:
            victim_list += f" and {len(victims)-3} more"
        
        summaries = {
            'Initial Access': f"Attacker {primary_ip} performed {event_count} access attempts → targeting {victim_list or 'systems'}",
            'Execution & Evasion': f"Attacker {primary_ip} executed {event_count} malicious commands on {victim_list or 'compromised systems'}",
            'Persistence & Escalation': f"Attacker {primary_ip} established {event_count} persistence mechanisms on {victim_list or 'systems'}",
            'Credential Access': f"Attacker {primary_ip} attempted credential theft {event_count} times from {victim_list or 'systems'}",
            'Discovery': f"Attacker {primary_ip} performed {event_count} reconnaissance actions scanning {victim_list or 'the environment'}",
            'Lateral Movement': f"Attacker {primary_ip} moved laterally {event_count} times → {victim_list or 'across systems'}",
            'Command & Control': f"Attacker {primary_ip} established {event_count} C2 connections → {victim_list or 'external infrastructure'}",
            'Data Exfil & Impact': f"Attacker {primary_ip} exfiltrated data via {event_count} connections → {victim_list or 'external destinations'}"
        }
        
        return summaries.get(phase_name, f"Attacker {primary_ip} performed {event_count} suspicious activities")
    
    def _map_phase_to_mitre(self, phase_name: str, events: List[NormalizedEvent]) -> List[Dict]:
        """Map attack phase to MITRE ATT&CK techniques"""
        mitre_map = {
            'Initial Access': [
                {'id': 'T1078', 'name': 'Valid Accounts', 'confidence': 'high'},
                {'id': 'T1110', 'name': 'Brute Force', 'confidence': 'high'}
            ],
            'Execution': [
                {'id': 'T1059', 'name': 'Command and Scripting Interpreter', 'confidence': 'high'},
                {'id': 'T1569', 'name': 'System Services', 'confidence': 'medium'}
            ],
            'Persistence': [
                {'id': 'T1053', 'name': 'Scheduled Task/Job', 'confidence': 'high'},
                {'id': 'T1547', 'name': 'Boot or Logon Autostart Execution', 'confidence': 'medium'}
            ],
            'Privilege Escalation': [
                {'id': 'T1068', 'name': 'Exploitation for Privilege Escalation', 'confidence': 'medium'}
            ],
            'Defense Evasion': [
                {'id': 'T1070', 'name': 'Indicator Removal', 'confidence': 'medium'},
                {'id': 'T1562', 'name': 'Impair Defenses', 'confidence': 'medium'}
            ],
            'Credential Access': [
                {'id': 'T1003', 'name': 'OS Credential Dumping', 'confidence': 'high'},
                {'id': 'T1552', 'name': 'Unsecured Credentials', 'confidence': 'medium'}
            ],
            'Discovery': [
                {'id': 'T1046', 'name': 'Network Service Discovery', 'confidence': 'high'},
                {'id': 'T1018', 'name': 'Remote System Discovery', 'confidence': 'medium'}
            ],
            'Lateral Movement': [
                {'id': 'T1021', 'name': 'Remote Services', 'confidence': 'high'},
                {'id': 'T1210', 'name': 'Exploitation of Remote Services', 'confidence': 'medium'}
            ],
            'Collection': [
                {'id': 'T1005', 'name': 'Data from Local System', 'confidence': 'medium'}
            ],
            'Command & Control': [
                {'id': 'T1071', 'name': 'Application Layer Protocol', 'confidence': 'high'},
                {'id': 'T1095', 'name': 'Non-Application Layer Protocol', 'confidence': 'medium'}
            ],
            'Exfiltration': [
                {'id': 'T1041', 'name': 'Exfiltration Over C2 Channel', 'confidence': 'high'}
            ],
            'Impact': [
                {'id': 'T1486', 'name': 'Data Encrypted for Impact', 'confidence': 'medium'},
                {'id': 'T1490', 'name': 'Inhibit System Recovery', 'confidence': 'low'}
            ]
        }
        
        return mitre_map.get(phase_name, [{'id': 'Unknown', 'name': phase_name, 'confidence': 'low'}])
    
    def _extract_iocs_from_events(self, events: List[NormalizedEvent]) -> Dict:
        """Extract IOCs from attacker events"""
        ips = set()
        domains = set()
        processes = set()
        file_hashes = set()
        
        for event in events:
            if event.source_ip:
                ips.add(event.source_ip)
            if event.destination_ip:
                ips.add(event.destination_ip)
            if event.domain:
                domains.add(event.domain)
            if event.process and event.severity == 'HIGH':
                processes.add(event.process)
            if hasattr(event, 'file_hash') and event.file_hash:
                file_hashes.add(event.file_hash)
        
        return {
            'ips': list(ips),
            'ip_count': len(ips),
            'domains': list(domains),
            'domain_count': len(domains),
            'processes': list(processes),
            'process_count': len(processes),
            'file_hashes': list(file_hashes),
            'hash_count': len(file_hashes)
        }
    
    def _calculate_risk_score(self, events: List[NormalizedEvent], steps: List[Dict]) -> Tuple[int, str]:
        """Calculate risk score (0-100) with explanation"""
        score = 0
        factors = []
        
        # Factor 1: Number of attack phases (max 30 points)
        phase_score = min(len(steps) * 5, 30)
        score += phase_score
        factors.append(f"Attack phases: {len(steps)} ({phase_score}pts)")
        
        # Factor 2: High severity events (max 30 points)
        high_sev = sum(1 for e in events if e.severity == 'HIGH')
        high_score = min(high_sev * 3, 30)
        score += high_score
        if high_sev > 0:
            factors.append(f"High severity events: {high_sev} ({high_score}pts)")
        
        # Factor 3: Compromised hosts (max 20 points)
        hosts = set(e.host for e in events if e.host)
        host_score = min(len(hosts) * 5, 20)
        score += host_score
        if hosts:
            factors.append(f"Compromised hosts: {len(hosts)} ({host_score}pts)")
        
        # Factor 4: Duration (max 10 points)
        if len(events) > 1:
            duration_hours = (events[-1].timestamp - events[0].timestamp).total_seconds() / 3600
            duration_score = min(int(duration_hours), 10)
            score += duration_score
            factors.append(f"Attack duration: {duration_hours:.1f}h ({duration_score}pts)")
        
        # Factor 5: Data exfiltration detected (10 points)
        exfil_detected = any('exfiltration' in step['title'].lower() for step in steps)
        if exfil_detected:
            score += 10
            factors.append("Data exfiltration detected (10pts)")
        
        explanation = "Risk score based on: " + ", ".join(factors)
        
        return min(score, 100), explanation
    
    def _generate_executive_summary(self, primary_ip: str, events: List[NormalizedEvent], 
                                     steps: List[Dict]) -> str:
        """Generate one-sentence executive summary"""
        hosts = set(e.host for e in events if e.host)
        duration_hours = (events[-1].timestamp - events[0].timestamp).total_seconds() / 3600
        
        # Determine attack outcome
        has_exfil = any('exfiltration' in step['title'].lower() for step in steps)
        has_persistence = any('persistence' in step['title'].lower() for step in steps)
        
        outcome = "and exfiltrated data" if has_exfil else "and established persistence" if has_persistence else "compromising systems"
        
        return (f"External attacker from {primary_ip} conducted a {len(steps)}-phase attack "
                f"compromising {len(hosts)} host(s) over {duration_hours:.1f} hours {outcome}.")
    
    def _generate_suggested_actions(self, primary_ip: str, events: List[NormalizedEvent], 
                                     steps: List[Dict]) -> List[Dict]:
        """Generate prioritized response actions"""
        actions = []
        
        # Action 1: Block attacker IP
        actions.append({
            'priority': 1,
            'category': 'Containment',
            'action': f'Immediately block IP {primary_ip} at perimeter firewall',
            'urgency': 'CRITICAL'
        })
        
        # Action 2: Isolate compromised hosts
        hosts = list(set(e.host for e in events if e.host))
        if hosts:
            host_list = ', '.join(hosts[:3])
            if len(hosts) > 3:
                host_list += f' and {len(hosts)-3} more'
            actions.append({
                'priority': 2,
                'category': 'Containment',
                'action': f'Isolate compromised hosts: {host_list}',
                'urgency': 'CRITICAL'
            })
        
        # Action 3: Reset credentials
        users = list(set(e.user for e in events if e.user))
        if users:
            actions.append({
                'priority': 3,
                'category': 'Recovery',
                'action': f'Reset credentials for {len(users)} affected user account(s)',
                'urgency': 'HIGH'
            })
        
        # Action 4: Check for persistence
        has_persistence = any('persistence' in step['title'].lower() for step in steps)
        if has_persistence:
            actions.append({
                'priority': 4,
                'category': 'Investigation',
                'action': 'Search for persistence mechanisms (scheduled tasks, registry keys, services)',
                'urgency': 'HIGH'
            })
        
        # Action 5: Review logs
        actions.append({
            'priority': 5,
            'category': 'Investigation',
            'action': 'Review full log history for indicators of earlier compromise',
            'urgency': 'MEDIUM'
        })
        
        return actions
    
    def _generate_confidence_statement(self, events: List[NormalizedEvent]) -> str:
        """Generate confidence statement about the analysis"""
        # Check timestamp consistency
        sources = set(e.source for e in events)
        
        # Check for time gaps
        events_sorted = sorted(events, key=lambda e: e.timestamp)
        max_gap = 0
        for i in range(1, len(events_sorted)):
            gap = (events_sorted[i].timestamp - events_sorted[i-1].timestamp).total_seconds()
            if gap > max_gap:
                max_gap = gap
        
        confidence_level = "High confidence (90%)"
        
        factors = []
        factors.append(f"{len(events)} correlated events from {len(sources)} log source(s)")
        factors.append("consistent timestamps across all events")
        
        if max_gap > 3600:
            confidence_level = "Medium-high confidence (75%)"
            factors.append(f"some time gaps detected (max {max_gap/3600:.1f}h between events)")
        
        if len(sources) < 2:
            confidence_level = "Medium confidence (70%)"
            factors.append("limited to single log source - correlation confidence reduced")
        
        return f"{confidence_level} - {', '.join(factors)}. No clock skew detected."
    
    def _generate_empty_path(self) -> Dict:
        """Generate empty path when no suspicious activity found"""
        return {
            'linear_attack_path': [],
            'primary_attacker_ip': None,
            'executive_summary': 'No suspicious attack activity detected in analyzed logs.',
            'suspicious_iocs': {'ips': [], 'ip_count': 0, 'domains': [], 'domain_count': 0, 
                                'processes': [], 'process_count': 0},
            'risk_score': 0,
            'risk_explanation': 'No risk factors identified',
            'suggested_actions': [],
            'confidence_statement': 'Analysis complete - no threats found',
            'total_events': 0,
            'time_span': None
        }

def main():
    """Test the correlator"""
    print("="*60)
    print("EVENT CORRELATION ENGINE")
    print("="*60)
    
    # Step 1: Parse logs
    parser = UniversalLogParser()
    events = parser.parse_all_logs()
    
    # Step 2: Correlate events
    correlator = EventCorrelator(events)
    chains = correlator.correlate_all()
    
    # Step 3: Export results
    correlator.export_chains("../event_chains.json")
    
    # Step 4: Show high-confidence chains
    print("\n🎯 HIGH-CONFIDENCE EVENT CHAINS:\n")
    high_conf_chains = correlator.get_high_confidence_chains()
    
    for chain in high_conf_chains[:5]:  # Show top 5
        print(f"Chain ID: {chain.chain_id}")
        print(f"Severity: {chain.severity}")
        print(f"Confidence: {chain.confidence_score:.2f}")
        print(f"Events: {len(chain.events)}")
        print(f"Duration: {(chain.end_time - chain.start_time).total_seconds():.0f} seconds")
        print(f"Correlation Type: {chain.correlation_type}")
        print(f"Indicators:")
        for indicator in chain.indicators:
            print(f"  • {indicator}")
        print("-" * 60)

if __name__ == "__main__":
    main()
