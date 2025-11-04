"""
Ransomware Attack Log Generator - Compatible Format
Generates logs that match the existing parser format
"""

import json
from datetime import datetime, timedelta

base_time = datetime(2024, 11, 4, 9, 15, 0)

def gen_ts(minutes):
    return (base_time + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S")

# Attack config
ATTACKER_IP = "45.142.214.123"
VICTIM_HOST = "10.0.5.87"
VICTIM_USER = "sarah.johnson"
C2_SERVER = "194.61.24.102"
C2_DOMAIN = "update-checker-cdn.com"
LATERAL_TARGETS = ["10.0.5.15", "10.0.5.92", "10.0.5.103"]

print("🦠 Generating Ransomware Attack Logs (Compatible Format)...")

# We'll generate 3 separate files that the parser recognizes

# ============================================================================
# FIREWALL LOGS (CEF Format)
# ============================================================================
firewall_logs = []

# Initial connection - phishing site
firewall_logs.append(f"CEF:0|Firewall|ASA|9.0|106023|Connection allowed|3|rt={gen_ts(0)} src={VICTIM_HOST} dst={ATTACKER_IP} spt=54321 dpt=80 proto=TCP act=allowed")

# Malware download
firewall_logs.append(f"CEF:0|Firewall|ASA|9.0|106023|Connection allowed|7|rt={gen_ts(12)} src={VICTIM_HOST} dst={ATTACKER_IP} spt=54322 dpt=80 proto=TCP act=allowed cn1=524288 cn1Label=BytesIn cn2=2456 cn2Label=BytesOut")

# C2 communications (8 beacons)
for i in range(8):
    firewall_logs.append(f"CEF:0|Firewall|ASA|9.0|106023|Connection allowed|8|rt={gen_ts(23 + i*2)} src={VICTIM_HOST} dst={C2_SERVER} spt={54400+i} dpt=443 proto=TCP act=allowed cn1={500+i*100} cn1Label=BytesIn cn2={300+i*50} cn2Label=BytesOut")

# Lateral movement - SMB connections
for idx, target in enumerate(LATERAL_TARGETS):
    firewall_logs.append(f"CEF:0|Firewall|ASA|9.0|106023|Connection allowed|7|rt={gen_ts(30 + idx*3)} src={VICTIM_HOST} dst={target} spt={55000+idx} dpt=445 proto=TCP act=allowed")
    firewall_logs.append(f"CEF:0|Firewall|ASA|9.0|106023|Connection allowed|7|rt={gen_ts(31 + idx*3)} src={VICTIM_HOST} dst={target} spt={55100+idx} dpt=445 proto=TCP act=allowed cn1=524288 cn1Label=BytesIn cn2=1024 cn2Label=BytesOut")

# Data exfiltration - large transfer
firewall_logs.append(f"CEF:0|Firewall|ASA|9.0|106023|Connection allowed|10|rt={gen_ts(50)} src={VICTIM_HOST} dst={C2_SERVER} spt=56789 dpt=443 proto=TCP act=allowed cn1=52428800 cn1Label=BytesIn cn2=1024 cn2Label=BytesOut")

# Port scanning
for i in range(10):
    scan_ip = f"10.0.5.{20+i}"
    firewall_logs.append(f"CEF:0|Firewall|ASA|9.0|106014|Connection denied|5|rt={gen_ts(20 + i)} src={VICTIM_HOST} dst={scan_ip} spt={60000+i} dpt=445 proto=TCP act=denied")

with open('ransomware_firewall.log', 'w') as f:
    f.write('\n'.join(firewall_logs))
print(f"✅ Generated {len(firewall_logs)} firewall events")

# ============================================================================
# EDR LOGS (JSON Format)
# ============================================================================
edr_logs = []

# Malware download
edr_logs.append({
    "timestamp": gen_ts(12),
    "event_type": "file_creation",
    "host": VICTIM_HOST,
    "process_name": "chrome.exe",
    "process_path": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
    "command_line": "chrome.exe --download",
    "parent_process": "explorer.exe",
    "user": VICTIM_USER,
    "file_path": "C:\\Users\\sarah.johnson\\Downloads\\invoice2024.exe",
    "file_hash": "a3f8d9e2c1b4567890abcdef12345678",
    "pid": 4521,
    "ppid": 2156,
    "severity": "HIGH",
    "signature": "Malicious Executable Download"
})

# TrickBot execution
edr_logs.append({
    "timestamp": gen_ts(13),
    "event_type": "process_creation",
    "host": VICTIM_HOST,
    "process_name": "invoice2024.exe",
    "process_path": "C:\\Users\\sarah.johnson\\Downloads\\invoice2024.exe",
    "command_line": "invoice2024.exe",
    "parent_process": "explorer.exe",
    "user": VICTIM_USER,
    "pid": 4532,
    "ppid": 2156,
    "severity": "CRITICAL",
    "signature": "TrickBot Malware Execution"
})

# Persistence - copy to AppData
edr_logs.append({
    "timestamp": gen_ts(14),
    "event_type": "file_creation",
    "host": VICTIM_HOST,
    "process_name": "invoice2024.exe",
    "process_path": "C:\\Users\\sarah.johnson\\Downloads\\invoice2024.exe",
    "command_line": "invoice2024.exe",
    "parent_process": "explorer.exe",
    "user": VICTIM_USER,
    "file_path": "C:\\Users\\sarah.johnson\\AppData\\Roaming\\winupdate.exe",
    "file_hash": "a3f8d9e2c1b4567890abcdef12345678",
    "pid": 4532,
    "ppid": 2156,
    "severity": "HIGH",
    "signature": "Malware Persistence"
})

# Windows Defender disabled
edr_logs.append({
    "timestamp": gen_ts(16),
    "event_type": "service_modification",
    "host": VICTIM_HOST,
    "process_name": "winupdate.exe",
    "process_path": "C:\\Users\\sarah.johnson\\AppData\\Roaming\\winupdate.exe",
    "command_line": "winupdate.exe -disable-av",
    "parent_process": "services.exe",
    "user": VICTIM_USER,
    "pid": 4598,
    "ppid": 1024,
    "severity": "CRITICAL",
    "signature": "Windows Defender Disabled"
})

# Process injection
edr_logs.append({
    "timestamp": gen_ts(17),
    "event_type": "process_injection",
    "host": VICTIM_HOST,
    "process_name": "svchost.exe",
    "process_path": "C:\\Windows\\System32\\svchost.exe",
    "command_line": "svchost.exe -k netsvcs",
    "parent_process": "services.exe",
    "user": "SYSTEM",
    "pid": 1456,
    "ppid": 1024,
    "severity": "CRITICAL",
    "signature": "Code Injection Detected"
})

# Mimikatz - credential dumping
edr_logs.append({
    "timestamp": gen_ts(18),
    "event_type": "credential_access",
    "host": VICTIM_HOST,
    "process_name": "svchost.exe",
    "process_path": "C:\\Windows\\System32\\svchost.exe",
    "command_line": "svchost.exe -k netsvcs",
    "parent_process": "services.exe",
    "user": "SYSTEM",
    "pid": 1456,
    "ppid": 1024,
    "severity": "CRITICAL",
    "signature": "LSASS Memory Dump - Mimikatz"
})

# Sensitive file access
sensitive_files = [
    "C:\\Finance\\Q4_2024_Reports.xlsx",
    "C:\\HR\\Employee_Records.xlsx",
    "C:\\Legal\\Contracts_2024.pdf",
    "C:\\Development\\source_code.zip",
    "C:\\Users\\sarah.johnson\\Documents\\Passwords.txt"
]

for idx, file_path in enumerate(sensitive_files):
    edr_logs.append({
        "timestamp": gen_ts(43 + idx),
        "event_type": "file_access",
        "host": VICTIM_HOST,
        "process_name": "svchost.exe",
        "process_path": "C:\\Windows\\System32\\svchost.exe",
        "command_line": "svchost.exe -k netsvcs",
        "parent_process": "services.exe",
        "user": VICTIM_USER,
        "file_path": file_path,
        "pid": 1456,
        "ppid": 1024,
        "severity": "MEDIUM",
        "signature": "Sensitive File Access"
    })

# Archive creation
edr_logs.append({
    "timestamp": gen_ts(48),
    "event_type": "file_creation",
    "host": VICTIM_HOST,
    "process_name": "svchost.exe",
    "process_path": "C:\\Windows\\System32\\svchost.exe",
    "command_line": "svchost.exe -k netsvcs",
    "parent_process": "services.exe",
    "user": VICTIM_USER,
    "file_path": "C:\\Users\\sarah.johnson\\AppData\\Local\\Temp\\data.zip",
    "file_size": 52428800,
    "pid": 1456,
    "ppid": 1024,
    "severity": "HIGH",
    "signature": "Large Archive Created"
})

# Ryuk payload download
edr_logs.append({
    "timestamp": gen_ts(63),
    "event_type": "file_creation",
    "host": VICTIM_HOST,
    "process_name": "svchost.exe",
    "process_path": "C:\\Windows\\System32\\svchost.exe",
    "command_line": "svchost.exe -k netsvcs",
    "parent_process": "services.exe",
    "user": "SYSTEM",
    "file_path": "C:\\Windows\\Temp\\ryuk.exe",
    "file_hash": "9f8e7d6c5b4a321098765fedcba98765",
    "pid": 1456,
    "ppid": 1024,
    "severity": "CRITICAL",
    "signature": "Ryuk Ransomware Payload"
})

# Ryuk execution
edr_logs.append({
    "timestamp": gen_ts(64),
    "event_type": "process_creation",
    "host": VICTIM_HOST,
    "process_name": "ryuk.exe",
    "process_path": "C:\\Windows\\Temp\\ryuk.exe",
    "command_line": "ryuk.exe -fast",
    "parent_process": "svchost.exe",
    "user": "SYSTEM",
    "pid": 7890,
    "ppid": 1456,
    "severity": "CRITICAL",
    "signature": "Ryuk Ransomware Execution"
})

# File encryption (15 files)
for i in range(15):
    edr_logs.append({
        "timestamp": gen_ts(65 + i),
        "event_type": "file_modification",
        "host": VICTIM_HOST,
        "process_name": "ryuk.exe",
        "process_path": "C:\\Windows\\Temp\\ryuk.exe",
        "command_line": "ryuk.exe -fast",
        "parent_process": "svchost.exe",
        "user": "SYSTEM",
        "file_path": f"C:\\Users\\sarah.johnson\\Documents\\document_{i+1}.docx.RYK",
        "pid": 7890,
        "ppid": 1456,
        "severity": "CRITICAL",
        "signature": "File Encrypted by Ransomware"
    })

# Ransom note
edr_logs.append({
    "timestamp": gen_ts(80),
    "event_type": "file_creation",
    "host": VICTIM_HOST,
    "process_name": "ryuk.exe",
    "process_path": "C:\\Windows\\Temp\\ryuk.exe",
    "command_line": "ryuk.exe -fast",
    "parent_process": "svchost.exe",
    "user": "SYSTEM",
    "file_path": "C:\\Users\\sarah.johnson\\Desktop\\RyukReadMe.txt",
    "pid": 7890,
    "ppid": 1456,
    "severity": "CRITICAL",
    "signature": "Ransom Note Created"
})

# Lateral movement targets
for idx, target_ip in enumerate(LATERAL_TARGETS):
    # Malware copied
    edr_logs.append({
        "timestamp": gen_ts(31 + idx*3),
        "event_type": "file_creation",
        "host": target_ip,
        "process_name": "System",
        "process_path": "C:\\Windows\\System32\\ntoskrnl.exe",
        "command_line": "System",
        "parent_process": "System",
        "user": "administrator",
        "file_path": "C:\\Windows\\Temp\\winupdate.exe",
        "file_hash": "a3f8d9e2c1b4567890abcdef12345678",
        "pid": 4,
        "ppid": 0,
        "severity": "HIGH",
        "signature": "Malware Lateral Spread"
    })
    
    # Ryuk on lateral targets
    edr_logs.append({
        "timestamp": gen_ts(82 + idx*2),
        "event_type": "process_creation",
        "host": target_ip,
        "process_name": "ryuk.exe",
        "process_path": "C:\\Windows\\Temp\\ryuk.exe",
        "command_line": "ryuk.exe -fast",
        "parent_process": "winupdate.exe",
        "user": "administrator",
        "pid": 8000 + idx,
        "ppid": 5000 + idx,
        "severity": "CRITICAL",
        "signature": "Ryuk Ransomware Execution"
    })

with open('ransomware_edr.json', 'w') as f:
    json.dump(edr_logs, f, indent=2)
print(f"✅ Generated {len(edr_logs)} EDR events")

# ============================================================================
# DNS LOGS (JSON Format)
# ============================================================================
dns_logs = []

# C2 domain lookups
for i in range(8):
    dns_logs.append({
        "timestamp": gen_ts(23 + i*2),
        "source_ip": VICTIM_HOST,
        "query_name": C2_DOMAIN,
        "query_type": "A",
        "response_code": "NOERROR",
        "answer": C2_SERVER,
        "ttl": 300,
        "severity": "HIGH"
    })

# Active Directory lookup
dns_logs.append({
    "timestamp": gen_ts(22),
    "source_ip": VICTIM_HOST,
    "query_name": "_ldap._tcp.dc._msdcs.corp.local",
    "query_type": "SRV",
    "response_code": "NOERROR",
    "answer": "10.0.0.10",
    "ttl": 600,
    "severity": "MEDIUM"
})

with open('ransomware_dns.json', 'w') as f:
    json.dump(dns_logs, f, indent=2)
print(f"✅ Generated {len(dns_logs)} DNS events")

# ============================================================================
# WEB PROXY LOGS (CSV Format)
# ============================================================================
import csv

web_proxy_logs = []

# Phishing site visit
web_proxy_logs.append({
    "timestamp": gen_ts(0),
    "source_ip": VICTIM_HOST,
    "destination_ip": ATTACKER_IP,
    "destination_port": 80,
    "protocol": "TCP",
    "action": "allowed",
    "url": "http://legitmate-company.com/invoice/urgent.php",
    "method": "GET",
    "status_code": 302,
    "bytes_in": 512,
    "bytes_out": 1024,
    "user": VICTIM_USER,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0)",
    "category": "Suspicious",
    "threat_score": 7.5
})

# Malware download
web_proxy_logs.append({
    "timestamp": gen_ts(12),
    "source_ip": VICTIM_HOST,
    "destination_ip": ATTACKER_IP,
    "destination_port": 80,
    "protocol": "TCP",
    "action": "allowed",
    "url": f"http://{ATTACKER_IP}/documents/invoice2024.php",
    "method": "GET",
    "status_code": 200,
    "bytes_in": 524288,
    "bytes_out": 2456,
    "user": VICTIM_USER,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "category": "Malware",
    "threat_score": 9.5
})

# C2 communication
web_proxy_logs.append({
    "timestamp": gen_ts(25),
    "source_ip": VICTIM_HOST,
    "destination_ip": C2_SERVER,
    "destination_port": 443,
    "protocol": "TCP",
    "action": "allowed",
    "url": f"https://{C2_DOMAIN}/api/v2/check",
    "method": "POST",
    "status_code": 200,
    "bytes_in": 984,
    "bytes_out": 1456,
    "user": VICTIM_USER,
    "user_agent": "Mozilla/5.0",
    "category": "C2",
    "threat_score": 10.0
})

# Data exfiltration
web_proxy_logs.append({
    "timestamp": gen_ts(50),
    "source_ip": VICTIM_HOST,
    "destination_ip": C2_SERVER,
    "destination_port": 443,
    "protocol": "TCP",
    "action": "allowed",
    "url": f"https://{C2_DOMAIN}/upload",
    "method": "POST",
    "status_code": 200,
    "bytes_in": 512,
    "bytes_out": 52428800,
    "user": VICTIM_USER,
    "user_agent": "Mozilla/5.0",
    "category": "Data Loss",
    "threat_score": 10.0
})

with open('ransomware_web_proxy.csv', 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=web_proxy_logs[0].keys())
    writer.writeheader()
    writer.writerows(web_proxy_logs)
print(f"✅ Generated {len(web_proxy_logs)} Web Proxy events")

# ============================================================================
# WINDOWS SECURITY LOGS (JSON Format)
# ============================================================================
windows_logs = []

# Process creation - TrickBot
windows_logs.append({
    "timestamp": gen_ts(13),
    "event_id": 4688,
    "event_type": "process_creation",
    "computer_name": "WKS-087",
    "user": VICTIM_USER,
    "process_name": "invoice2024.exe",
    "process_path": "C:\\Users\\sarah.johnson\\Downloads\\invoice2024.exe",
    "parent_process_name": "explorer.exe",
    "logon_id": "0x123456",
    "severity": "high"
})

# Scheduled task creation
windows_logs.append({
    "timestamp": gen_ts(15),
    "event_id": 4698,
    "event_type": "scheduled_task_created",
    "computer_name": "WKS-087",
    "user": VICTIM_USER,
    "task_name": "WindowsSecurityUpdate",
    "task_command": "C:\\Users\\sarah.johnson\\AppData\\Roaming\\winupdate.exe",
    "logon_id": "0x123456",
    "severity": "high"
})

# Service stopped - Windows Defender
windows_logs.append({
    "timestamp": gen_ts(16),
    "event_id": 7036,
    "event_type": "service_stopped",
    "computer_name": "WKS-087",
    "service_name": "WinDefend",
    "user": "SYSTEM",
    "severity": "high"
})

# Sensitive privilege use
windows_logs.append({
    "timestamp": gen_ts(18),
    "event_id": 4673,
    "event_type": "sensitive_privilege_use",
    "computer_name": "WKS-087",
    "user": VICTIM_USER,
    "process_name": "svchost.exe",
    "privilege": "SeDebugPrivilege",
    "logon_id": "0x123456",
    "severity": "high"
})

# Network authentication - lateral movement
for idx, target in enumerate(LATERAL_TARGETS):
    windows_logs.append({
        "timestamp": gen_ts(30 + idx*3),
        "event_id": 4624,
        "event_type": "successful_logon",
        "computer_name": f"WKS-{target.split('.')[-1]}",
        "user": "administrator",
        "logon_type": 3,  # Network logon
        "source_ip": VICTIM_HOST,
        "logon_id": f"0x{200000+idx}",
        "severity": "high"
    })

with open('ransomware_windows_security.json', 'w') as f:
    json.dump(windows_logs, f, indent=2)
print(f"✅ Generated {len(windows_logs)} Windows Security events")

print("\n" + "="*60)
print("✅ RANSOMWARE ATTACK LOGS GENERATED!")
print("="*60)
total = len(firewall_logs) + len(edr_logs) + len(dns_logs) + len(web_proxy_logs) + len(windows_logs)
print(f"\nTotal Events: {total}")
print("\nGenerated Files:")
print("  📄 ransomware_firewall.log")
print("  📄 ransomware_edr.json")
print("  📄 ransomware_dns.json")
print("  📄 ransomware_web_proxy.csv")
print("  📄 ransomware_windows_security.json")
print("\n🎯 TO USE IN DASHBOARD:")
print("1. Upload ALL 5 files via 'Upload Your Own Logs'")
print("2. Click 'Analyze Uploaded Logs'")
print("3. See the ransomware attack analysis!")
