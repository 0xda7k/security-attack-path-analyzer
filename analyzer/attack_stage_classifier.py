"""
Attack Stage Classifier
Maps events to attack lifecycle stages (reconnaissance, initial access, execution, etc.)
"""

from enum import Enum
from typing import List, Dict, Optional
from collections import defaultdict
from datetime import datetime

from log_parser import NormalizedEvent, EventType, LogSource


class AttackStage(Enum):
    """Attack lifecycle stages based on cyber kill chain"""
    RECONNAISSANCE = "Reconnaissance"
    INITIAL_ACCESS = "Initial Access"
    EXECUTION = "Execution"
    PERSISTENCE = "Persistence"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    DEFENSE_EVASION = "Defense Evasion"
    CREDENTIAL_ACCESS = "Credential Access"
    DISCOVERY = "Discovery"
    LATERAL_MOVEMENT = "Lateral Movement"
    COLLECTION = "Collection"
    COMMAND_AND_CONTROL = "Command and Control"
    EXFILTRATION = "Exfiltration"
    IMPACT = "Impact"
    UNKNOWN = "Unknown"


class StageClassifier:
    """Classifies events into attack stages"""
    
    def __init__(self):
        self.stage_indicators = self._build_indicators()
    
    def _build_indicators(self) -> Dict:
        """Build pattern indicators for each stage"""
        return {
            AttackStage.RECONNAISSANCE: {
                'keywords': ['scan', 'enumerate', 'probe', 'reconnaissance'],
                'event_types': [],
                'ports': [21, 22, 23, 25, 80, 443, 445, 3389],  # Common scan targets
                'patterns': lambda e: self._is_port_scan(e)
            },
            AttackStage.INITIAL_ACCESS: {
                'keywords': ['phishing', 'exploit', 'brute force', 'password spray'],
                'event_types': [EventType.AUTHENTICATION],
                'severity': ['HIGH', 'MEDIUM'],
                'patterns': lambda e: e.event_type == EventType.AUTHENTICATION and 
                                      'failed' in str(e.action).lower()
            },
            AttackStage.EXECUTION: {
                'keywords': ['powershell', 'cmd.exe', 'wscript', 'cscript', 'mshta', 
                            'rundll32', 'regsvr32', '-enc', '-encoded', 'invoke-expression',
                            'downloadstring', 'iex'],
                'event_types': [EventType.PROCESS_EXECUTION],
                'patterns': lambda e: self._is_suspicious_execution(e)
            },
            AttackStage.PERSISTENCE: {
                'keywords': ['scheduled task', 'schtasks', 'registry', 'run key', 
                            'startup', 'service', 'wmi', 'persistence'],
                'event_types': [EventType.SCHEDULED_TASK, EventType.REGISTRY_MODIFICATION],
                'patterns': lambda e: self._is_persistence_mechanism(e)
            },
            AttackStage.PRIVILEGE_ESCALATION: {
                'keywords': ['privilege', 'escalation', 'uac bypass', 'token', 
                            'runas', 'administrator', 'system', 'elevated'],
                'event_types': [],
                'patterns': lambda e: self._is_privilege_escalation(e)
            },
            AttackStage.CREDENTIAL_ACCESS: {
                'keywords': ['mimikatz', 'lsass', 'credential', 'password', 'ntds.dit',
                            'sam', 'hashdump', 'sekurlsa', 'kerberos', 'ticket'],
                'event_types': [],
                'patterns': lambda e: self._is_credential_theft(e)
            },
            AttackStage.LATERAL_MOVEMENT: {
                'keywords': ['psexec', 'wmi', 'remote', 'invoke-command', 'winrm',
                            'enter-pssession', 'rdp', 'smb', 'admin$', 'c$'],
                'event_types': [],
                'patterns': lambda e: self._is_lateral_movement(e)
            },
            AttackStage.COMMAND_AND_CONTROL: {
                'keywords': ['c2', 'beacon', 'callback', 'command and control'],
                'event_types': [EventType.DNS_QUERY, EventType.NETWORK_CONNECTION],
                'patterns': lambda e: self._is_c2_activity(e)
            },
            AttackStage.EXFILTRATION: {
                'keywords': ['exfil', 'upload', 'transfer', 'copy', 'download'],
                'event_types': [],
                'patterns': lambda e: self._is_exfiltration(e)
            }
        }
    
    def classify_event(self, event: NormalizedEvent) -> AttackStage:
        """Classify a single event into attack stage"""
        
        # Check each stage's indicators
        for stage, indicators in self.stage_indicators.items():
            # Check event type match
            if indicators.get('event_types') and event.event_type in indicators['event_types']:
                return stage
            
            # Check keyword match in command line, process, or action
            keywords = indicators.get('keywords', [])
            text_fields = [
                str(event.command_line or '').lower(),
                str(event.process or '').lower(),
                str(event.action or '').lower(),
                str(event.domain or '').lower()
            ]
            
            for keyword in keywords:
                if any(keyword.lower() in field for field in text_fields):
                    return stage
            
            # Check pattern match
            pattern_func = indicators.get('patterns')
            if pattern_func and pattern_func(event):
                return stage
        
        return AttackStage.UNKNOWN
    
    def _is_port_scan(self, event: NormalizedEvent) -> bool:
        """Detect port scanning activity"""
        # Will be detected in correlation phase
        return False
    
    def _is_suspicious_execution(self, event: NormalizedEvent) -> bool:
        """Detect suspicious process execution"""
        if event.event_type != EventType.PROCESS_EXECUTION:
            return False
        
        cmd = (event.command_line or '').lower()
        suspicious_patterns = [
            '-enc', '-encoded', 'downloadstring', 'invoke-expression',
            'bypass', 'hidden', 'noprofile', 'noninteractive'
        ]
        
        return any(pattern in cmd for pattern in suspicious_patterns)
    
    def _is_persistence_mechanism(self, event: NormalizedEvent) -> bool:
        """Detect persistence mechanisms"""
        if event.event_type in [EventType.SCHEDULED_TASK, EventType.REGISTRY_MODIFICATION]:
            return True
        
        cmd = (event.command_line or event.action or '').lower()
        return any(term in cmd for term in ['schtasks', 'registry', 'run key', 'startup'])
    
    def _is_privilege_escalation(self, event: NormalizedEvent) -> bool:
        """Detect privilege escalation attempts"""
        if event.severity == 'HIGH' and event.user:
            user_lower = event.user.lower()
            if any(admin in user_lower for admin in ['admin', 'system', 'root']):
                return True
        return False
    
    def _is_credential_theft(self, event: NormalizedEvent) -> bool:
        """Detect credential theft activity"""
        cmd = (event.command_line or event.process or '').lower()
        cred_indicators = ['mimikatz', 'lsass', 'credential', 'hashdump', 'sekurlsa']
        return any(indicator in cmd for indicator in cred_indicators)
    
    def _is_lateral_movement(self, event: NormalizedEvent) -> bool:
        """Detect lateral movement"""
        cmd = (event.command_line or '').lower()
        lateral_indicators = ['psexec', 'wmi', 'invoke-command', 'enter-pssession']
        
        if any(indicator in cmd for indicator in lateral_indicators):
            return True
        
        # Check for SMB connections to admin shares
        if event.event_type == EventType.NETWORK_CONNECTION:
            if event.destination_port in [445, 139]:  # SMB ports
                return True
        
        return False
    
    def _is_c2_activity(self, event: NormalizedEvent) -> bool:
        """Detect C2 communication"""
        # Check for suspicious external connections
        if event.event_type == EventType.NETWORK_CONNECTION:
            if event.severity in ['MEDIUM', 'HIGH']:
                return True
        
        # Check for suspicious DNS queries
        if event.event_type == EventType.DNS_QUERY:
            if event.domain and len(event.domain) > 40:  # Suspiciously long
                return True
        
        return False
    
    def _is_exfiltration(self, event: NormalizedEvent) -> bool:
        """Detect data exfiltration"""
        # Large outbound connections
        if event.event_type == EventType.NETWORK_CONNECTION:
            if event.severity == 'HIGH':
                return True
        
        # Web upload activity
        if event.event_type == EventType.WEB_REQUEST:
            if event.action and 'post' in event.action.lower():
                return True
        
        return False
    
    def group_events_by_stage(self, events: List[NormalizedEvent]) -> Dict[AttackStage, List[NormalizedEvent]]:
        """Group events by their attack stage"""
        stages = defaultdict(list)
        
        for event in events:
            stage = self.classify_event(event)
            stages[stage].append(event)
            # Store stage in event for later use
            event.attack_stage = stage
        
        return dict(stages)
    
    def get_stage_timeline(self, events: List[NormalizedEvent]) -> List[Dict]:
        """Get chronological progression of attack stages"""
        classified = [(self.classify_event(e), e) for e in events]
        
        timeline = []
        current_stage = None
        stage_start = None
        stage_events = []
        
        for stage, event in sorted(classified, key=lambda x: x[1].timestamp):
            if stage != current_stage and stage != AttackStage.UNKNOWN:
                if current_stage:
                    timeline.append({
                        'stage': current_stage,
                        'start_time': stage_start,
                        'end_time': stage_events[-1].timestamp if stage_events else stage_start,
                        'event_count': len(stage_events),
                        'events': stage_events
                    })
                
                current_stage = stage
                stage_start = event.timestamp
                stage_events = [event]
            else:
                stage_events.append(event)
        
        # Add last stage
        if current_stage and stage_events:
            timeline.append({
                'stage': current_stage,
                'start_time': stage_start,
                'end_time': stage_events[-1].timestamp,
                'event_count': len(stage_events),
                'events': stage_events
            })
        
        return timeline


# Add attack_stage attribute to NormalizedEvent dynamically
def add_stage_attribute():
    """Add attack_stage attribute to NormalizedEvent class"""
    if not hasattr(NormalizedEvent, 'attack_stage'):
        NormalizedEvent.attack_stage = None


add_stage_attribute()
