"""
Attack Narrative Generator
Creates human-readable chronological stories from attack chains
"""

from typing import List, Dict
from datetime import datetime

from log_parser import NormalizedEvent
from attack_stage_classifier import AttackStage, StageClassifier
from mitre_mapper import MITREMapper


class AttackNarrative:
    """Generates human-readable attack stories"""
    
    def __init__(self):
        self.stage_classifier = StageClassifier()
        self.mitre_mapper = MITREMapper()
    
    def generate_narrative(self, events: List[NormalizedEvent]) -> Dict:
        """Generate complete attack narrative"""
        
        # Sort events chronologically
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        
        # Classify stages
        timeline = self.stage_classifier.get_stage_timeline(sorted_events)
        
        # Map MITRE techniques
        mitre_analysis = self.mitre_mapper.generate_mitre_summary(sorted_events)
        
        # Identify key entities
        entities = self._extract_entities(sorted_events)
        
        # Build story
        story = self._build_story(sorted_events, timeline, mitre_analysis, entities)
        
        return {
            'story': story,
            'timeline': timeline,
            'mitre_analysis': mitre_analysis,
            'entities': entities,
            'total_events': len(sorted_events),
            'duration': self._calculate_duration(sorted_events)
        }
    
    def _extract_entities(self, events: List[NormalizedEvent]) -> Dict:
        """Extract key entities from attack"""
        
        entities = {
            'attacker_ips': set(),
            'victim_ips': set(),
            'compromised_hosts': set(),
            'c2_domains': set(),
            'malicious_processes': set(),
            'suspicious_files': set()
        }
        
        for event in events:
            # Attacker IPs (external)
            if event.source_ip and self._is_external_ip(event.source_ip):
                entities['attacker_ips'].add(event.source_ip)
            
            # Victim IPs (internal)
            if event.dest_ip and self._is_internal_ip(event.dest_ip):
                entities['victim_ips'].add(event.dest_ip)
            
            # Compromised hosts
            if event.source_ip and event.severity in ['high', 'critical']:
                if self._is_internal_ip(event.source_ip):
                    entities['compromised_hosts'].add(event.source_ip)
            
            # C2 domains
            if event.domain and self._is_suspicious_domain(event.domain):
                entities['c2_domains'].add(event.domain)
            
            # Malicious processes
            if event.process and self._is_suspicious_process(event.process):
                entities['malicious_processes'].add(event.process)
            
            # Suspicious files
            if event.file_path and self._is_suspicious_file(event.file_path):
                entities['suspicious_files'].add(event.file_path)
        
        # Convert sets to sorted lists
        return {k: sorted(list(v)) for k, v in entities.items()}
    
    def _build_story(self, events: List[NormalizedEvent], timeline: List[Dict], 
                     mitre_analysis: Dict, entities: Dict) -> str:
        """Build complete attack story"""
        
        story_parts = []
        
        # Title
        story_parts.append("## Attack Campaign Overview\n")
        
        # Summary
        summary = self._generate_summary(events, timeline, mitre_analysis, entities)
        story_parts.append(summary)
        story_parts.append("\n---\n")
        
        # Chronological narrative
        story_parts.append("## Attack Timeline\n")
        narrative = self._generate_chronological_narrative(timeline, events)
        story_parts.append(narrative)
        story_parts.append("\n---\n")
        
        # Key findings
        story_parts.append("## Key Findings\n")
        findings = self._generate_findings(mitre_analysis, entities)
        story_parts.append(findings)
        
        return "\n".join(story_parts)
    
    def _generate_summary(self, events: List[NormalizedEvent], timeline: List[Dict],
                         mitre_analysis: Dict, entities: Dict) -> str:
        """Generate executive summary"""
        
        start_time = events[0].timestamp.strftime("%Y-%m-%d %H:%M:%S")
        end_time = events[-1].timestamp.strftime("%Y-%m-%d %H:%M:%S")
        
        # APT attribution
        apt_str = ""
        if mitre_analysis['apt_matches']:
            top_apt = mitre_analysis['apt_matches'][0]
            apt_str = f"\n- **Suspected APT Group:** {top_apt['group']} ({top_apt['confidence']}% confidence)"
        
        summary = f"""
**Attack detected from {start_time} to {end_time}**

A sophisticated attack campaign was detected involving {len(entities['attacker_ips'])} attacker IP(s) targeting {len(entities['victim_ips'])} internal host(s). The attack progressed through {len(timeline)} distinct stages and employed {mitre_analysis['total_techniques']} different MITRE ATT&CK techniques.
{apt_str}

**Impact:**
- **Compromised Hosts:** {len(entities['compromised_hosts'])} system(s)
- **C2 Infrastructure:** {len(entities['c2_domains'])} domain(s)
- **Malicious Activity:** {len(events)} security events
- **Attack Stages:** {len(timeline)} stage(s)
"""
        return summary
    
    def _generate_chronological_narrative(self, timeline: List[Dict], 
                                         events: List[NormalizedEvent]) -> str:
        """Generate chronological attack narrative"""
        
        narrative_parts = []
        
        for idx, stage_info in enumerate(timeline, 1):
            stage = stage_info['stage']
            stage_events = stage_info['events']
            start_time = stage_info['start_time'].strftime("%H:%M:%S")
            
            narrative_parts.append(f"\n### Stage {idx}: {stage.value} ({start_time})\n")
            
            # Stage description
            stage_desc = self._get_stage_description(stage, stage_events)
            narrative_parts.append(stage_desc)
            
            # Key events in this stage
            key_events = self._extract_key_events(stage_events)
            if key_events:
                narrative_parts.append("\n**Notable Activity:**")
                for event in key_events[:3]:  # Top 3 events
                    event_desc = self._describe_event(event)
                    narrative_parts.append(f"- {event_desc}")
        
        return "\n".join(narrative_parts)
    
    def _get_stage_description(self, stage: AttackStage, events: List[NormalizedEvent]) -> str:
        """Get human-readable description of attack stage"""
        
        descriptions = {
            AttackStage.RECONNAISSANCE: "Attacker performed reconnaissance to identify targets and vulnerabilities",
            AttackStage.INITIAL_ACCESS: "Attacker gained initial foothold into the environment",
            AttackStage.EXECUTION: "Malicious code was executed on compromised systems",
            AttackStage.PERSISTENCE: "Attacker established mechanisms to maintain access",
            AttackStage.PRIVILEGE_ESCALATION: "Attacker elevated privileges to gain higher-level access",
            AttackStage.DEFENSE_EVASION: "Attacker attempted to avoid detection by security tools",
            AttackStage.CREDENTIAL_ACCESS: "Attacker attempted to steal credentials and authentication material",
            AttackStage.DISCOVERY: "Attacker explored the environment to understand the network",
            AttackStage.LATERAL_MOVEMENT: "Attacker moved across the network to other systems",
            AttackStage.COLLECTION: "Attacker gathered data of interest for exfiltration",
            AttackStage.COMMAND_AND_CONTROL: "Attacker communicated with external infrastructure",
            AttackStage.EXFILTRATION: "Attacker stole data from the environment",
            AttackStage.IMPACT: "Attacker caused damage or disruption to systems"
        }
        
        base_desc = descriptions.get(stage, "Suspicious activity detected")
        event_count = len(events)
        
        return f"{base_desc}. ({event_count} event{'s' if event_count != 1 else ''} detected)\n"
    
    def _extract_key_events(self, events: List[NormalizedEvent]) -> List[NormalizedEvent]:
        """Extract most important events from a stage"""
        
        # Prioritize by severity
        severity_priority = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        
        sorted_events = sorted(
            events,
            key=lambda e: severity_priority.get(e.severity, 0),
            reverse=True
        )
        
        return sorted_events[:5]  # Top 5
    
    def _describe_event(self, event: NormalizedEvent) -> str:
        """Create human-readable event description"""
        
        time_str = event.timestamp.strftime("%H:%M:%S")
        
        # Command execution
        if event.command_line:
            return f"`{time_str}` - Executed: `{event.command_line[:80]}...`"
        
        # Network connection
        if event.source_ip and event.dest_ip:
            return f"`{time_str}` - Connection: {event.source_ip} → {event.dest_ip}"
        
        # Process activity
        if event.process:
            return f"`{time_str}` - Process: {event.process}"
        
        # DNS query
        if event.domain:
            return f"`{time_str}` - DNS Query: {event.domain}"
        
        # Generic
        return f"`{time_str}` - {event.action or 'Suspicious activity'}"
    
    def _generate_findings(self, mitre_analysis: Dict, entities: Dict) -> str:
        """Generate key findings summary"""
        
        findings = []
        
        # Attacker IPs
        if entities['attacker_ips']:
            findings.append(f"**Attacker IP Addresses:** {', '.join(entities['attacker_ips'][:5])}")
        
        # Compromised hosts
        if entities['compromised_hosts']:
            findings.append(f"**Compromised Hosts:** {', '.join(entities['compromised_hosts'][:5])}")
        
        # C2 infrastructure
        if entities['c2_domains']:
            findings.append(f"**C2 Domains:** {', '.join(entities['c2_domains'][:5])}")
        
        # Top MITRE techniques
        if mitre_analysis['techniques_detected']:
            top_techniques = mitre_analysis['techniques_detected'][:5]
            tech_list = [f"{t['id']} ({t['name']})" for t in top_techniques]
            findings.append(f"**Top MITRE Techniques:** {', '.join(tech_list)}")
        
        # APT matches
        if mitre_analysis['apt_matches']:
            apt_list = [f"{apt['group']} ({apt['confidence']}%)" 
                       for apt in mitre_analysis['apt_matches'][:3]]
            findings.append(f"**Potential APT Groups:** {', '.join(apt_list)}")
        
        return "\n".join(f"- {f}" for f in findings)
    
    def _calculate_duration(self, events: List[NormalizedEvent]) -> str:
        """Calculate attack duration"""
        if len(events) < 2:
            return "N/A"
        
        duration = events[-1].timestamp - events[0].timestamp
        hours = duration.total_seconds() / 3600
        
        if hours < 1:
            return f"{int(duration.total_seconds() / 60)} minutes"
        elif hours < 24:
            return f"{int(hours)} hours"
        else:
            return f"{int(hours / 24)} days"
    
    def _is_external_ip(self, ip: str) -> bool:
        """Check if IP is external"""
        internal_prefixes = ['10.', '172.16.', '192.168.', '127.']
        return not any(ip.startswith(prefix) for prefix in internal_prefixes)
    
    def _is_internal_ip(self, ip: str) -> bool:
        """Check if IP is internal"""
        return not self._is_external_ip(ip)
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Check if domain is suspicious"""
        suspicious_keywords = ['c2', 'malware', 'evil', 'bad', 'pastebin', 'tempuri']
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
        
        domain_lower = domain.lower()
        return (any(kw in domain_lower for kw in suspicious_keywords) or
                any(domain_lower.endswith(tld) for tld in suspicious_tlds) or
                len(domain) > 50)  # Very long domains
    
    def _is_suspicious_process(self, process: str) -> bool:
        """Check if process is suspicious"""
        suspicious = ['powershell', 'cmd.exe', 'wmic', 'psexec', 'mimikatz', 
                     'procdump', 'rundll32']
        process_lower = process.lower()
        return any(susp in process_lower for susp in suspicious)
    
    def _is_suspicious_file(self, file_path: str) -> bool:
        """Check if file is suspicious"""
        suspicious_ext = ['.exe', '.dll', '.ps1', '.bat', '.vbs', '.hta']
        suspicious_paths = ['\\temp\\', '\\appdata\\', '\\programdata\\']
        
        file_lower = file_path.lower()
        return (any(file_lower.endswith(ext) for ext in suspicious_ext) and
                any(path in file_lower for path in suspicious_paths))
