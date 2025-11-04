"""
PCAP Parser
Parses packet capture files (.pcap, .pcapng) and converts to normalized events
"""

import logging
from datetime import datetime
from pathlib import Path
from typing import List, Optional
from collections import defaultdict

try:
    from scapy.all import rdpcap, IP, TCP, UDP, DNS, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("⚠️  scapy not installed. PCAP parsing disabled. Install with: pip install scapy")

from log_parser import NormalizedEvent, LogSource, EventType

logger = logging.getLogger(__name__)


class PCAPParser:
    """Parser for PCAP network capture files"""
    
    @staticmethod
    def parse_pcap_file(pcap_path: Path) -> List[NormalizedEvent]:
        """Parse PCAP file and return normalized events"""
        
        if not SCAPY_AVAILABLE:
            logger.error("scapy library not available for PCAP parsing")
            return []
        
        events = []
        
        try:
            logger.info(f"📦 Parsing PCAP file: {pcap_path}")
            packets = rdpcap(str(pcap_path))
            
            # Track connections
            connections = defaultdict(int)
            dns_queries = {}
            
            for pkt in packets:
                try:
                    # Extract timestamp
                    timestamp = datetime.fromtimestamp(float(pkt.time))
                    
                    # Process IP packets
                    if IP in pkt:
                        src_ip = pkt[IP].src
                        dst_ip = pkt[IP].dst
                        
                        # Network connection event
                        if TCP in pkt or UDP in pkt:
                            protocol = "TCP" if TCP in pkt else "UDP"
                            src_port = pkt[TCP].sport if TCP in pkt else pkt[UDP].sport
                            dst_port = pkt[TCP].dport if TCP in pkt else pkt[UDP].dport
                            
                            # Track connection
                            conn_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}"
                            connections[conn_key] += 1
                            
                            # Determine severity
                            severity = "LOW"
                            if dst_port in [22, 23, 3389]:  # SSH, Telnet, RDP
                                severity = "MEDIUM"
                            elif dst_port in [445, 135, 139]:  # SMB, RPC
                                severity = "MEDIUM"
                            
                            # Create event (sample every Nth packet to avoid overload)
                            if connections[conn_key] == 1:  # First packet of connection
                                event = NormalizedEvent(
                                    timestamp=timestamp,
                                    source=LogSource.FIREWALL,
                                    event_type=EventType.NETWORK_CONNECTION,
                                    severity=severity,
                                    source_ip=src_ip,
                                    destination_ip=dst_ip,
                                    source_port=src_port,
                                    destination_port=dst_port,
                                    protocol=protocol,
                                    action="ALLOW",
                                    raw_data={
                                        'pcap_source': str(pcap_path.name),
                                        'packet_count': connections[conn_key]
                                    }
                                )
                                events.append(event)
                        
                        # DNS queries
                        if DNS in pkt and pkt[DNS].qr == 0:  # DNS query (not response)
                            query_name = pkt[DNS].qd.qname.decode('utf-8').rstrip('.')
                            
                            event = NormalizedEvent(
                                timestamp=timestamp,
                                source=LogSource.DNS,
                                event_type=EventType.DNS_QUERY,
                                severity="LOW",
                                source_ip=src_ip,
                                destination_ip=dst_ip,
                                domain=query_name,
                                action="QUERY",
                                raw_data={
                                    'pcap_source': str(pcap_path.name),
                                    'query_type': pkt[DNS].qd.qtype
                                }
                            )
                            events.append(event)
                            dns_queries[query_name] = src_ip
                
                except Exception as e:
                    logger.debug(f"Error parsing packet: {e}")
                    continue
            
            logger.info(f"✓ Parsed {len(events)} events from PCAP ({len(packets)} packets)")
            return events
            
        except Exception as e:
            logger.error(f"Error reading PCAP file: {e}")
            return []
    
    @staticmethod
    def detect_suspicious_patterns(events: List[NormalizedEvent]) -> dict:
        """Detect suspicious patterns in network traffic"""
        
        patterns = {
            'port_scans': [],
            'dns_tunneling': [],
            'beaconing': [],
            'large_transfers': []
        }
        
        # Port scan detection
        src_to_ports = defaultdict(set)
        for event in events:
            if event.event_type == EventType.NETWORK_CONNECTION:
                src_to_ports[event.source_ip].add(event.destination_port)
        
        for src_ip, ports in src_to_ports.items():
            if len(ports) > 10:  # Scanned more than 10 ports
                patterns['port_scans'].append({
                    'source_ip': src_ip,
                    'ports_scanned': len(ports),
                    'ports': list(ports)[:20]  # First 20
                })
        
        # DNS tunneling detection (long domain names)
        for event in events:
            if event.event_type == EventType.DNS_QUERY and event.domain:
                if len(event.domain) > 50:  # Suspiciously long
                    patterns['dns_tunneling'].append({
                        'domain': event.domain,
                        'source_ip': event.source_ip,
                        'timestamp': event.timestamp
                    })
        
        return patterns


def add_pcap_support_to_parser():
    """Add PCAP parsing capability to UniversalLogParser"""
    
    # This will be integrated into the main parser
    pass


if __name__ == "__main__":
    # Test PCAP parsing
    if SCAPY_AVAILABLE:
        parser = PCAPParser()
        # Test with sample PCAP if available
        print("✅ PCAP parser ready")
    else:
        print("❌ Install scapy: pip install scapy")
