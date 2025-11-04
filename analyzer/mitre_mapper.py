"""
MITRE ATT&CK Technique Mapper
Maps detected behaviors to MITRE ATT&CK techniques and identifies APT groups
"""

from typing import List, Dict, Set, Tuple, Optional
from collections import defaultdict
from dataclasses import dataclass

from log_parser import NormalizedEvent, EventType
from attack_stage_classifier import AttackStage


@dataclass
class MITRETechnique:
    """MITRE ATT&CK Technique"""
    id: str
    name: str
    tactic: str
    description: str
    indicators: List[str]
    stage: AttackStage


class MITREMapper:
    """Maps events to MITRE ATT&CK techniques"""
    
    def __init__(self):
        self.techniques = self._load_top_techniques()
        self.apt_groups = self._load_apt_patterns()
    
    def _load_top_techniques(self) -> Dict[str, MITRETechnique]:
        """Load top 30 MITRE ATT&CK techniques"""
        techniques = {
            # INITIAL ACCESS
            "T1566": MITRETechnique(
                "T1566", "Phishing", "Initial Access",
                "Adversaries may send phishing messages to gain access",
                ["phishing", "email", "attachment", "malicious link"],
                AttackStage.INITIAL_ACCESS
            ),
            "T1078": MITRETechnique(
                "T1078", "Valid Accounts", "Initial Access",
                "Adversaries may obtain credentials and use them to access systems",
                ["credential", "valid account", "stolen password"],
                AttackStage.INITIAL_ACCESS
            ),
            
            # EXECUTION
            "T1059.001": MITRETechnique(
                "T1059.001", "PowerShell", "Execution",
                "Adversaries may abuse PowerShell for execution",
                ["powershell", "powershell.exe", "ps1", "-enc", "-encoded", "invoke-expression", "iex"],
                AttackStage.EXECUTION
            ),
            "T1059.003": MITRETechnique(
                "T1059.003", "Windows Command Shell", "Execution",
                "Adversaries may abuse cmd.exe for execution",
                ["cmd.exe", "cmd", "command prompt", "batch"],
                AttackStage.EXECUTION
            ),
            "T1203": MITRETechnique(
                "T1203", "Exploitation for Client Execution", "Execution",
                "Adversaries may exploit software vulnerabilities",
                ["exploit", "vulnerability", "cve"],
                AttackStage.EXECUTION
            ),
            
            # PERSISTENCE
            "T1053.005": MITRETechnique(
                "T1053.005", "Scheduled Task", "Persistence",
                "Adversaries may abuse scheduled tasks for persistence",
                ["schtasks", "scheduled task", "task scheduler", "at.exe"],
                AttackStage.PERSISTENCE
            ),
            "T1547.001": MITRETechnique(
                "T1547.001", "Registry Run Keys", "Persistence",
                "Adversaries may achieve persistence via registry run keys",
                ["registry", "run key", "currentversion\\run", "runonce"],
                AttackStage.PERSISTENCE
            ),
            "T1543.003": MITRETechnique(
                "T1543.003", "Windows Service", "Persistence",
                "Adversaries may create or modify Windows services",
                ["service", "sc.exe", "new-service", "services.msc"],
                AttackStage.PERSISTENCE
            ),
            
            # PRIVILEGE ESCALATION
            "T1548.002": MITRETechnique(
                "T1548.002", "Bypass User Account Control", "Privilege Escalation",
                "Adversaries may bypass UAC mechanisms",
                ["uac", "bypass", "eventvwr", "fodhelper"],
                AttackStage.PRIVILEGE_ESCALATION
            ),
            
            # DEFENSE EVASION
            "T1070.001": MITRETechnique(
                "T1070.001", "Clear Windows Event Logs", "Defense Evasion",
                "Adversaries may clear event logs to hide activity",
                ["clear", "event log", "wevtutil", "cleareventlog"],
                AttackStage.DEFENSE_EVASION
            ),
            "T1562.001": MITRETechnique(
                "T1562.001", "Disable or Modify Tools", "Defense Evasion",
                "Adversaries may disable security tools",
                ["disable", "firewall", "antivirus", "defender", "security"],
                AttackStage.DEFENSE_EVASION
            ),
            
            # CREDENTIAL ACCESS
            "T1003.001": MITRETechnique(
                "T1003.001", "LSASS Memory", "Credential Access",
                "Adversaries may attempt to access credential material stored in LSASS",
                ["mimikatz", "lsass", "lsass.exe", "sekurlsa", "procdump"],
                AttackStage.CREDENTIAL_ACCESS
            ),
            "T1003.002": MITRETechnique(
                "T1003.002", "Security Account Manager", "Credential Access",
                "Adversaries may attempt to extract credential material from SAM",
                ["sam", "security account manager", "reg save hklm\\sam"],
                AttackStage.CREDENTIAL_ACCESS
            ),
            "T1003.003": MITRETechnique(
                "T1003.003", "NTDS", "Credential Access",
                "Adversaries may attempt to access Active Directory domain database",
                ["ntds.dit", "ntds", "ntdsutil", "domain controller"],
                AttackStage.CREDENTIAL_ACCESS
            ),
            "T1110": MITRETechnique(
                "T1110", "Brute Force", "Credential Access",
                "Adversaries may use brute force techniques to gain access",
                ["brute force", "password spray", "failed login", "authentication failed"],
                AttackStage.CREDENTIAL_ACCESS
            ),
            
            # DISCOVERY
            "T1087": MITRETechnique(
                "T1087", "Account Discovery", "Discovery",
                "Adversaries may attempt to get account information",
                ["net user", "net group", "get-aduser", "whoami"],
                AttackStage.DISCOVERY
            ),
            "T1018": MITRETechnique(
                "T1018", "Remote System Discovery", "Discovery",
                "Adversaries may attempt to get a listing of other systems",
                ["net view", "ping", "nslookup", "arp", "network scan"],
                AttackStage.DISCOVERY
            ),
            
            # LATERAL MOVEMENT
            "T1021.001": MITRETechnique(
                "T1021.001", "Remote Desktop Protocol", "Lateral Movement",
                "Adversaries may use RDP to move laterally",
                ["rdp", "remote desktop", "mstsc", "3389"],
                AttackStage.LATERAL_MOVEMENT
            ),
            "T1021.002": MITRETechnique(
                "T1021.002", "SMB/Windows Admin Shares", "Lateral Movement",
                "Adversaries may use SMB for lateral movement",
                ["smb", "admin$", "c$", "ipc$", "psexec", "\\\\"],
                AttackStage.LATERAL_MOVEMENT
            ),
            "T1021.006": MITRETechnique(
                "T1021.006", "Windows Remote Management", "Lateral Movement",
                "Adversaries may use WinRM for lateral movement",
                ["winrm", "invoke-command", "enter-pssession", "wsman"],
                AttackStage.LATERAL_MOVEMENT
            ),
            "T1047": MITRETechnique(
                "T1047", "Windows Management Instrumentation", "Lateral Movement",
                "Adversaries may abuse WMI for execution",
                ["wmi", "wmic", "get-wmiobject", "invoke-wmimethod"],
                AttackStage.LATERAL_MOVEMENT
            ),
            
            # COLLECTION
            "T1560": MITRETechnique(
                "T1560", "Archive Collected Data", "Collection",
                "Adversaries may compress or encrypt data before exfiltration",
                ["zip", "rar", "7zip", "compress", "archive"],
                AttackStage.COLLECTION
            ),
            
            # COMMAND AND CONTROL
            "T1071.001": MITRETechnique(
                "T1071.001", "Web Protocols", "Command and Control",
                "Adversaries may use web protocols for C2",
                ["http", "https", "web", "c2", "beacon"],
                AttackStage.COMMAND_AND_CONTROL
            ),
            "T1071.004": MITRETechnique(
                "T1071.004", "DNS", "Command and Control",
                "Adversaries may use DNS for C2",
                ["dns", "dns query", "nslookup", "dns tunnel"],
                AttackStage.COMMAND_AND_CONTROL
            ),
            "T1573": MITRETechnique(
                "T1573", "Encrypted Channel", "Command and Control",
                "Adversaries may use encryption to hide C2 traffic",
                ["encrypt", "ssl", "tls", "https"],
                AttackStage.COMMAND_AND_CONTROL
            ),
            
            # EXFILTRATION
            "T1041": MITRETechnique(
                "T1041", "Exfiltration Over C2 Channel", "Exfiltration",
                "Adversaries may steal data over existing C2 channel",
                ["exfiltration", "exfil", "c2", "upload", "data transfer"],
                AttackStage.EXFILTRATION
            ),
            "T1048": MITRETechnique(
                "T1048", "Exfiltration Over Alternative Protocol", "Exfiltration",
                "Adversaries may exfiltrate data over different protocol",
                ["ftp", "scp", "dns exfil", "icmp tunnel"],
                AttackStage.EXFILTRATION
            ),
            
            # IMPACT
            "T1486": MITRETechnique(
                "T1486", "Data Encrypted for Impact", "Impact",
                "Adversaries may encrypt data to disrupt availability",
                ["ransomware", "encrypt", "locked", "ransom"],
                AttackStage.IMPACT
            ),
        }
        
        return techniques
    
    def _load_apt_patterns(self) -> Dict[str, Dict]:
        """Load known APT group TTP patterns"""
        return {
            "APT29": {
                "name": "APT29 (Cozy Bear)",
                "description": "Russian APT group, sophisticated attacks",
                "common_ttps": ["T1566", "T1059.001", "T1053.005", "T1003.001", "T1071.001", "T1041"],
                "aliases": ["Cozy Bear", "The Dukes", "CozyDuke"]
            },
            "APT28": {
                "name": "APT28 (Fancy Bear)",
                "description": "Russian military intelligence group",
                "common_ttps": ["T1566", "T1203", "T1055", "T1071.001", "T1048"],
                "aliases": ["Fancy Bear", "Sofacy", "Pawn Storm"]
            },
            "APT1": {
                "name": "APT1 (Comment Crew)",
                "description": "Chinese APT group",
                "common_ttps": ["T1078", "T1021.001", "T1047", "T1003", "T1041"],
                "aliases": ["Comment Crew", "Byzantine Candor"]
            },
            "Lazarus": {
                "name": "Lazarus Group",
                "description": "North Korean APT group",
                "common_ttps": ["T1566", "T1059", "T1486", "T1041", "T1071"],
                "aliases": ["Hidden Cobra", "Guardians of Peace"]
            },
        }
    
    def map_event_to_technique(self, event: NormalizedEvent) -> List[str]:
        """Map an event to MITRE techniques"""
        matched_techniques = []
        
        # Text fields to search
        text_fields = [
            str(event.command_line or '').lower(),
            str(event.process or '').lower(),
            str(event.action or '').lower(),
            str(event.domain or '').lower(),
            str(event.file_path or '').lower()
        ]
        
        # Check each technique
        for tech_id, technique in self.techniques.items():
            for indicator in technique.indicators:
                if any(indicator.lower() in field for field in text_fields):
                    matched_techniques.append(tech_id)
                    break
        
        return matched_techniques
    
    def analyze_attack_chain(self, events: List[NormalizedEvent]) -> Dict:
        """Analyze attack chain and map to MITRE techniques"""
        
        technique_count = defaultdict(int)
        technique_events = defaultdict(list)
        
        # Map each event
        for event in events:
            techniques = self.map_event_to_technique(event)
            for tech_id in techniques:
                technique_count[tech_id] += 1
                technique_events[tech_id].append(event)
        
        # Build results
        detected_techniques = []
        for tech_id, count in technique_count.items():
            technique = self.techniques[tech_id]
            detected_techniques.append({
                'id': tech_id,
                'name': technique.name,
                'tactic': technique.tactic,
                'description': technique.description,
                'stage': technique.stage.value,
                'occurrence_count': count,
                'sample_events': technique_events[tech_id][:3]  # First 3 events
            })
        
        # Sort by occurrence
        detected_techniques.sort(key=lambda x: x['occurrence_count'], reverse=True)
        
        return {
            'total_techniques': len(detected_techniques),
            'techniques': detected_techniques,
            'technique_ids': list(technique_count.keys())
        }
    
    def identify_apt_group(self, detected_technique_ids: List[str]) -> List[Dict]:
        """Identify potential APT groups based on TTP matches"""
        
        matches = []
        detected_set = set(detected_technique_ids)
        
        for apt_id, apt_data in self.apt_groups.items():
            apt_ttps = set(apt_data['common_ttps'])
            
            # Calculate overlap
            matching_ttps = detected_set & apt_ttps
            match_percentage = len(matching_ttps) / len(apt_ttps) * 100 if apt_ttps else 0
            
            if match_percentage > 30:  # At least 30% match
                matches.append({
                    'group': apt_data['name'],
                    'confidence': round(match_percentage, 1),
                    'description': apt_data['description'],
                    'matching_techniques': list(matching_ttps),
                    'aliases': apt_data.get('aliases', [])
                })
        
        # Sort by confidence
        matches.sort(key=lambda x: x['confidence'], reverse=True)
        
        return matches
    
    def generate_mitre_summary(self, events: List[NormalizedEvent]) -> Dict:
        """Generate complete MITRE analysis summary"""
        
        # Analyze techniques
        technique_analysis = self.analyze_attack_chain(events)
        
        # Identify APT groups
        apt_matches = self.identify_apt_group(technique_analysis['technique_ids'])
        
        # Group by tactic
        tactics = defaultdict(list)
        for tech in technique_analysis['techniques']:
            tactics[tech['tactic']].append(tech)
        
        return {
            'techniques_detected': technique_analysis['techniques'],
            'total_techniques': technique_analysis['total_techniques'],
            'tactics': dict(tactics),
            'apt_matches': apt_matches,
            'top_technique': technique_analysis['techniques'][0] if technique_analysis['techniques'] else None
        }
