import streamlit as st
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import pandas as pd
from datetime import datetime
from pathlib import Path
import json

from log_parser import UniversalLogParser, LogSource, EventType
from event_correlator import EventCorrelator

# Page config
st.set_page_config(
    page_title="Advanced Attack Path Analyzer",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 3rem;
        font-weight: bold;
        background: linear-gradient(120deg, #e74c3c, #c0392b);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        text-align: center;
        padding: 20px 0;
    }
    
    .stage-node {
        padding: 15px;
        border-radius: 10px;
        margin: 10px 0;
        border-left: 5px solid;
    }
    
    .stage-high {
        background: #ffe6e6;
        border-color: #dc3545;
    }
    
    .stage-medium {
        background: #fff3e6;
        border-color: #fd7e14;
    }
    
    .stage-low {
        background: #e6ffe6;
        border-color: #28a745;
    }
    
    .event-detail {
        background: #f8f9fa;
        padding: 10px;
        border-radius: 5px;
        margin: 5px 0;
        font-family: monospace;
        font-size: 0.9rem;
    }
    
    .ioc-badge {
        display: inline-block;
        padding: 5px 10px;
        border-radius: 5px;
        margin: 5px;
        font-weight: bold;
    }
    
    .ioc-ip {
        background: #dc3545;
        color: white;
    }
    
    .ioc-user {
        background: #fd7e14;
        color: white;
    }
    
    .ioc-host {
        background: #6c757d;
        color: white;
    }
    
    .ioc-process {
        background: #6f42c1;
        color: white;
    }
</style>
""", unsafe_allow_html=True)

# Session state
if 'analysis_complete' not in st.session_state:
    st.session_state.analysis_complete = False
if 'events' not in st.session_state:
    st.session_state.events = []
if 'chains' not in st.session_state:
    st.session_state.chains = []
if 'correlator' not in st.session_state:
    st.session_state.correlator = None
if 'selected_stage_node' not in st.session_state:
    st.session_state.selected_stage_node = None

def load_and_analyze():
    """Load logs and perform analysis"""
    with st.spinner("🔄 Parsing logs..."):
        parser = UniversalLogParser(Path("d:/mini-proc/t1/logs"))
        events = parser.parse_all_logs()
        st.session_state.events = events
    
    with st.spinner("🔄 Correlating events..."):
        correlator = EventCorrelator(events)
        chains = correlator.correlate_all()
        st.session_state.chains = chains
        st.session_state.correlator = correlator
    
    st.session_state.analysis_complete = True
    st.success(f"✅ Analysis complete! Found {len(chains)} attack chains from {len(events)} events")

def map_events_to_kill_chain(events):
    """Map events to cyber kill chain stages with detailed classification"""
    stages = {
        '1. Reconnaissance': {'events': [], 'color': '#3498db', 'icon': '🔍'},
        '2. Initial Access': {'events': [], 'color': '#e74c3c', 'icon': '🚪'},
        '3. Execution': {'events': [], 'color': '#9b59b6', 'icon': '⚙️'},
        '4. Persistence': {'events': [], 'color': '#f39c12', 'icon': '🔗'},
        '5. Privilege Escalation': {'events': [], 'color': '#e67e22', 'icon': '⬆️'},
        '6. Credential Access': {'events': [], 'color': '#c0392b', 'icon': '🔑'},
        '7. Lateral Movement': {'events': [], 'color': '#16a085', 'icon': '↔️'},
        '8. Command & Control': {'events': [], 'color': '#2980b9', 'icon': '📡'},
        '9. Exfiltration': {'events': [], 'color': '#d35400', 'icon': '📤'}
    }
    
    for event in events:
        # Reconnaissance - External scanning, denied connections
        if event.source == LogSource.FIREWALL and event.action == 'DENY':
            if event.source_ip and not event.source_ip.startswith(('10.', '172.16.', '192.168.')):
                stages['1. Reconnaissance']['events'].append(event)
        
        # Initial Access - Authentication attempts
        elif event.event_type == EventType.AUTHENTICATION:
            stages['2. Initial Access']['events'].append(event)
        
        # Execution - Process creation, especially suspicious ones
        elif event.event_type == EventType.PROCESS_EXECUTION:
            stages['3. Execution']['events'].append(event)
            
            # Check for specific malicious processes
            if event.process:
                proc_lower = event.process.lower()
                if 'mimikatz' in proc_lower:
                    stages['6. Credential Access']['events'].append(event)
                if 'psexec' in proc_lower or 'wmic' in proc_lower:
                    stages['7. Lateral Movement']['events'].append(event)
        
        # Persistence - Scheduled tasks
        elif event.event_type == EventType.SCHEDULED_TASK:
            stages['4. Persistence']['events'].append(event)
        
        # Privilege Escalation - Token manipulation, privilege changes
        elif 'privilege' in str(event.action).lower() or 'SeDebugPrivilege' in str(event.raw_data):
            stages['5. Privilege Escalation']['events'].append(event)
        
        # Lateral Movement - Internal network connections to admin ports
        elif event.destination_port in [445, 3389, 135, 139] and event.source_ip:
            if event.source_ip.startswith('10.') and event.destination_ip and event.destination_ip.startswith('10.'):
                stages['7. Lateral Movement']['events'].append(event)
        
        # Command & Control - DNS anomalies, suspicious web traffic
        elif event.source == LogSource.DNS and event.action == 'NXDOMAIN':
            stages['8. Command & Control']['events'].append(event)
        elif event.source == LogSource.WEB_PROXY:
            if event.severity in ['MEDIUM', 'HIGH']:
                if event.severity == 'HIGH':
                    stages['9. Exfiltration']['events'].append(event)
                else:
                    stages['8. Command & Control']['events'].append(event)
    
    return stages

def create_advanced_kill_chain_graph(stages_data):
    """Create an advanced interactive kill chain graph"""
    
    # Prepare data
    stage_names = []
    stage_counts = []
    stage_colors = []
    stage_icons = []
    hover_texts = []
    
    for stage, data in stages_data.items():
        if not data['events']:
            continue
        
        stage_names.append(stage)
        stage_counts.append(len(data['events']))
        stage_colors.append(data['color'])
        stage_icons.append(data['icon'])
        
        # Create detailed hover text
        events = data['events']
        unique_ips = set()
        unique_users = set()
        unique_hosts = set()
        
        for e in events:
            if e.source_ip:
                unique_ips.add(e.source_ip)
            if e.destination_ip:
                unique_ips.add(e.destination_ip)
            if e.user:
                unique_users.add(e.user)
            if e.host:
                unique_hosts.add(e.host)
        
        hover_text = f"<b>{stage}</b><br>"
        hover_text += f"<br>📊 Events: {len(events)}"
        hover_text += f"<br>🌐 Unique IPs: {len(unique_ips)}"
        hover_text += f"<br>👤 Users: {len(unique_users)}"
        hover_text += f"<br>💻 Hosts: {len(unique_hosts)}"
        hover_text += f"<br><br>⏰ First: {events[0].timestamp.strftime('%H:%M:%S')}"
        hover_text += f"<br>⏰ Last: {events[-1].timestamp.strftime('%H:%M:%S')}"
        hover_text += f"<br><br><i>Select stage below for details</i>"
        
        hover_texts.append(hover_text)
    
    # Create figure with custom layout
    fig = go.Figure()
    
    # Calculate positions for horizontal flow with better spacing
    n_stages = len(stage_names)
    x_positions = [i * 2 for i in range(n_stages)]  # More horizontal spacing
    y_positions = [0] * n_stages
    
    # Draw arrows between stages
    for i in range(n_stages - 1):
        # Calculate arrow endpoints to stop at circle edge
        x0 = x_positions[i]
        x1 = x_positions[i+1]
        
        fig.add_annotation(
            x=x1 - 0.3,  # Stop before next circle
            y=0,
            ax=x0 + 0.3,  # Start after current circle
            ay=0,
            xref='x',
            yref='y',
            axref='x',
            ayref='y',
            showarrow=True,
            arrowhead=2,
            arrowsize=1.5,
            arrowwidth=4,
            arrowcolor='#95a5a6',
            opacity=0.7
        )
    
    # Calculate marker sizes based on event count (min 60, max 150)
    marker_sizes = []
    for count in stage_counts:
        if count > 1000:
            size = 150
        elif count > 100:
            size = 120
        elif count > 10:
            size = 90
        else:
            size = 70
        marker_sizes.append(size)
    
    # Draw stage nodes with better text positioning
    fig.add_trace(go.Scatter(
        x=x_positions,
        y=y_positions,
        mode='markers',
        marker=dict(
            size=marker_sizes,
            color=stage_colors,
            line=dict(color='white', width=5),
            symbol='circle',
            opacity=0.9
        ),
        hovertext=hover_texts,
        hoverinfo='text',
        customdata=stage_names,
        name='',
        showlegend=False
    ))
    
    # Add text annotations separately for better control
    for i, (x, stage_name, icon, count) in enumerate(zip(x_positions, stage_names, stage_icons, stage_counts)):
        # Stage name (shortened)
        short_name = stage_name.split('. ')[1]
        
        # Icon and name above the circle
        fig.add_annotation(
            x=x,
            y=0,
            text=f"<b>{icon}</b>",
            showarrow=False,
            font=dict(size=28, color='white'),
            yshift=0
        )
        
        # Stage name below the circle
        fig.add_annotation(
            x=x,
            y=-0.5,
            text=f"<b>{short_name}</b>",
            showarrow=False,
            font=dict(size=13, color='#2c3e50', family='Arial'),
            yshift=0
        )
        
        # Event count
        fig.add_annotation(
            x=x,
            y=-0.7,
            text=f"({count} events)",
            showarrow=False,
            font=dict(size=11, color='#7f8c8d'),
            yshift=0
        )
    
    # Update layout
    fig.update_layout(
        title={
            'text': '<b>🎯 Cyber Kill Chain - Attack Path Flow</b>',
            'x': 0.5,
            'xanchor': 'center',
            'font': {'size': 24, 'color': '#2c3e50'}
        },
        plot_bgcolor='#ffffff',
        paper_bgcolor='white',
        showlegend=False,
        hovermode='closest',
        xaxis=dict(
            showgrid=False,
            zeroline=False,
            showticklabels=False,
            range=[-1, max(x_positions) + 1]
        ),
        yaxis=dict(
            showgrid=False,
            zeroline=False,
            showticklabels=False,
            range=[-1.2, 0.8]
        ),
        height=450,
        margin=dict(l=40, r=40, t=80, b=40)
    )
    
    return fig

def display_stage_details(stage_name, stage_data, stages_dict):
    """Display detailed information for a selected stage"""
    
    events = stage_data['events']
    
    if not events:
        st.warning(f"No events detected in {stage_name}")
        return
    
    # Header with icon and count
    col1, col2, col3, col4 = st.columns([2, 1, 1, 1])
    with col1:
        st.markdown(f"## {stage_data['icon']} {stage_name}")
    with col2:
        st.metric("Events", len(events))
    with col3:
        high_sev = sum(1 for e in events if e.severity == 'HIGH')
        st.metric("High Severity", high_sev)
    with col4:
        duration = (events[-1].timestamp - events[0].timestamp).total_seconds() / 60
        st.metric("Duration", f"{duration:.1f}m")
    
    st.markdown("---")
    
    # MITRE ATT&CK mapping
    mitre_map = {
        '1. Reconnaissance': {
            'tactic': 'TA0043 - Reconnaissance',
            'techniques': ['T1595.001 - Active Scanning: Port Scan', 'T1046 - Network Service Discovery'],
            'description': '🔍 **Reconnaissance Phase**: Adversary is actively scanning the network perimeter to identify potential targets, open ports, and vulnerable services. This is typically the first stage of a targeted attack.',
            'why_suspicious': ['Multiple denied connection attempts from external IP', 'Systematic port scanning pattern detected', 'Scanning across multiple internal hosts']
        },
        '2. Initial Access': {
            'tactic': 'TA0001 - Initial Access',
            'techniques': ['T1078 - Valid Accounts', 'T1110.001 - Brute Force: Password Guessing', 'T1110.003 - Brute Force: Password Spraying'],
            'description': '🚪 **Initial Access Phase**: Adversary is attempting to gain initial foothold in the environment through credential-based attacks. Multiple failed authentication attempts followed by success indicate brute force attack.',
            'why_suspicious': ['High volume of failed authentication attempts', 'Successful login after failed attempts', 'Login from unusual source IP', 'Authentication outside normal hours']
        },
        '3. Execution': {
            'tactic': 'TA0002 - Execution',
            'techniques': ['T1059 - Command and Scripting Interpreter', 'T1204.002 - User Execution: Malicious File', 'T1106 - Native API'],
            'description': '⚙️ **Execution Phase**: Malicious code is being executed on the compromised system. Known malicious processes and suspicious executables detected.',
            'why_suspicious': ['Known malicious binary executed (payload.exe)', 'Process executed from unusual location', 'Suspicious command-line arguments', 'Unsigned or untrusted executable']
        },
        '4. Persistence': {
            'tactic': 'TA0003 - Persistence',
            'techniques': ['T1053.005 - Scheduled Task/Job', 'T1547 - Boot or Logon Autostart Execution'],
            'description': '🔗 **Persistence Phase**: Adversary is establishing persistence mechanisms to maintain access to the system across reboots and maintain long-term presence.',
            'why_suspicious': ['Scheduled task created by non-admin user', 'Task scheduled to run at unusual time', 'Task points to suspicious executable', 'Registry autorun keys modified']
        },
        '5. Privilege Escalation': {
            'tactic': 'TA0004 - Privilege Escalation',
            'techniques': ['T1134 - Access Token Manipulation', 'T1068 - Exploitation for Privilege Escalation'],
            'description': '⬆️ **Privilege Escalation Phase**: Adversary is attempting to gain higher-level permissions on the system, typically aiming for SYSTEM or Administrator privileges.',
            'why_suspicious': ['Token manipulation detected', 'Privilege debugging enabled', 'Suspicious privilege assignment', 'Exploitation of known vulnerability']
        },
        '6. Credential Access': {
            'tactic': 'TA0006 - Credential Access',
            'techniques': ['T1003.001 - OS Credential Dumping: LSASS Memory', 'T1555 - Credentials from Password Stores'],
            'description': '🔑 **Credential Access Phase**: Adversary is using credential dumping tools (Mimikatz) to harvest credentials from memory and password stores.',
            'why_suspicious': ['Mimikatz tool execution detected', 'LSASS memory access', 'Credential dumping behavior', 'SeDebugPrivilege abuse']
        },
        '7. Lateral Movement': {
            'tactic': 'TA0008 - Lateral Movement',
            'techniques': ['T1021.002 - Remote Services: SMB/Windows Admin Shares', 'T1570 - Lateral Tool Transfer', 'T1021.001 - Remote Desktop Protocol'],
            'description': '↔️ **Lateral Movement Phase**: Adversary is moving laterally across the network using tools like PsExec to compromise additional systems.',
            'why_suspicious': ['PsExec remote execution detected', 'SMB connections to multiple internal hosts', 'Remote service installation', 'Admin share access']
        },
        '8. Command & Control': {
            'tactic': 'TA0011 - Command and Control',
            'techniques': ['T1071.001 - Application Layer Protocol: Web Protocols', 'T1568.002 - Dynamic Resolution: Domain Generation Algorithms', 'T1573 - Encrypted Channel'],
            'description': '📡 **Command & Control Phase**: Adversary has established C2 communication channel, likely using DGA for resilience. NXDOMAIN errors indicate domain generation algorithm usage.',
            'why_suspicious': ['Multiple NXDOMAIN DNS responses', 'DGA pattern detected', 'Connection to known malicious IP', 'Beaconing behavior pattern']
        },
        '9. Exfiltration': {
            'tactic': 'TA0010 - Exfiltration',
            'techniques': ['T1041 - Exfiltration Over C2 Channel', 'T1567 - Exfiltration Over Web Service', 'T1020 - Automated Exfiltration'],
            'description': '📤 **Exfiltration Phase**: Adversary is stealing sensitive data from the compromised environment. Large data transfers to external IP detected.',
            'why_suspicious': ['Large volume data transfer', 'Transfer to external/suspicious IP', 'Data compression detected', 'Transfer during off-hours']
        }
    }
    
    if stage_name in mitre_map:
        info = mitre_map[stage_name]
        
        # Description
        st.markdown(info['description'])
        
        st.markdown("---")
        
        # MITRE ATT&CK details
        col1, col2 = st.columns([1, 1])
        
        with col1:
            st.markdown("### 🎯 MITRE ATT&CK Tactic")
            st.info(f"**{info['tactic']}**")
            
            st.markdown("### 🔧 Associated Techniques")
            for tech in info['techniques']:
                st.markdown(f"- `{tech}`")
        
        with col2:
            st.markdown("### ⚠️ Why This Is Suspicious")
            for reason in info['why_suspicious']:
                st.warning(f"🚨 {reason}")
    
    st.markdown("---")
    
    # Event details
    st.markdown(f"### 📋 Event Details ({len(events)} total events)")
    
    # Show up to 30 events per stage
    display_count = min(30, len(events))
    
    for i, event in enumerate(events[:display_count]):
        severity_emoji = {'HIGH': '🔴', 'MEDIUM': '🟡', 'LOW': '🟢', 'INFO': '⚪'}
        
        with st.expander(
            f"{severity_emoji.get(event.severity, '⚪')} Event {i+1}/{len(events)}: "
            f"{event.event_type.value} | "
            f"{event.timestamp.strftime('%Y-%m-%d %H:%M:%S')}",
            expanded=(i < 3)  # Expand first 3 events
        ):
            col1, col2, col3 = st.columns(3)
            
            with col1:
                st.markdown("#### 📊 Event Information")
                st.markdown(f"**Log Source**: `{event.source.value}`")
                st.markdown(f"**Event Type**: `{event.event_type.value}`")
                st.markdown(f"**Severity**: `{event.severity}`")
                st.markdown(f"**Action**: `{event.action}`")
                st.markdown(f"**Timestamp**: `{event.timestamp}`")
            
            with col2:
                st.markdown("#### 🌐 Network Information")
                if event.source_ip:
                    is_external = not event.source_ip.startswith(('10.', '172.16.', '192.168.', '127.'))
                    st.markdown(f"**Source IP**: `{event.source_ip}` {'🌍' if is_external else '🏠'}")
                else:
                    st.markdown("**Source IP**: `N/A`")
                
                if event.destination_ip:
                    st.markdown(f"**Destination IP**: `{event.destination_ip}`")
                if event.destination_port:
                    st.markdown(f"**Port**: `{event.destination_port}`")
                if event.protocol:
                    st.markdown(f"**Protocol**: `{event.protocol}`")
            
            with col3:
                st.markdown("#### 👤 Entity Information")
                if event.user:
                    st.markdown(f"**User**: `{event.user}`")
                if event.host:
                    st.markdown(f"**Host**: `{event.host}`")
                if event.process:
                    # Highlight malicious processes
                    proc = event.process
                    if any(x in proc.lower() for x in ['mimikatz', 'psexec', 'payload']):
                        st.markdown(f"**Process**: 🦠 `{proc}` ⚠️ **MALICIOUS**")
                    else:
                        st.markdown(f"**Process**: `{proc}`")
            
            # Show raw log
            if st.checkbox(f"Show raw log data", key=f"raw_{stage_name}_{i}"):
                st.code(str(event.raw_data)[:1000], language='json')
    
    if len(events) > display_count:
        st.info(f"ℹ️ Showing first {display_count} of {len(events)} events. "
                f"Additional {len(events) - display_count} events hidden for performance.")

def main():
    st.markdown('<h1 class="main-header">🔒 Advanced Attack Path Analyzer</h1>', unsafe_allow_html=True)
    
    # Sidebar
    with st.sidebar:
        st.markdown("## 🎛️ Control Panel")
        
        if st.button("🚀 Start Analysis", type="primary", use_container_width=True):
            load_and_analyze()
        
        if st.session_state.analysis_complete:
            st.success("✅ Analysis Complete")
            
            st.markdown("---")
            st.markdown("### 📊 Quick Stats")
            
            if st.session_state.correlator:
                stats = st.session_state.correlator.stats
                st.metric("Total Events", f"{stats['total_events']:,}")
                st.metric("Attack Chains", stats['chains_detected'])
                st.metric("Suspicious IPs", stats['suspicious_ips_found'])
                st.metric("Compromised Hosts", stats['compromised_hosts_found'])
        
        st.markdown("---")
        st.markdown("### ℹ️ About")
        st.info("Advanced multi-source attack path analyzer with MITRE ATT&CK mapping and detailed TTP analysis.")
    
    # Main content
    if not st.session_state.analysis_complete:
        st.info("👈 Click **Start Analysis** in the sidebar to begin")
        
        col1, col2, col3 = st.columns(3)
        with col1:
            st.markdown("### 🔍 Multi-Format Parser")
            st.write("Supports CEF, JSON, CSV log formats")
        with col2:
            st.markdown("### 🔗 Event Correlation")
            st.write("Links related events across all sources")
        with col3:
            st.markdown("### 🎯 Attack Detection")
            st.write("Maps attacks to MITRE ATT&CK framework")
        
        return
    
    # Main analysis
    if st.session_state.chains:
        chain = st.session_state.chains[0]
        
        # Map events to kill chain
        stages_data = map_events_to_kill_chain(chain.events)
        
        # Display interactive kill chain graph
        st.markdown("## 🗺️ Interactive Kill Chain Map")
        st.markdown("*Hover over stages to see summary, click a stage below to drill down into details*")
        
        fig = create_advanced_kill_chain_graph(stages_data)
        st.plotly_chart(fig, use_container_width=True)
        
        # Stage selector
        st.markdown("---")
        
        active_stages = [(name, data) for name, data in stages_data.items() if data['events']]
        
        if active_stages:
            stage_names = [name for name, _ in active_stages]
            
            selected_stage = st.selectbox(
                "🔍 Select a stage to view detailed analysis:",
                stage_names,
                format_func=lambda x: f"{stages_data[x]['icon']} {x} ({len(stages_data[x]['events'])} events)"
            )
            
            st.markdown("---")
            
            # Display selected stage details
            display_stage_details(selected_stage, stages_data[selected_stage], stages_data)
        
        # IOC Summary at bottom
        st.markdown("---")
        st.markdown("## 🚨 Indicators of Compromise (IOCs)")
        
        if chain.indicators:
            # Check if indicators is a dict or list
            if isinstance(chain.indicators, dict):
                cols = st.columns(4)
                col_idx = 0
                for key, value in chain.indicators.items():
                    with cols[col_idx % 4]:
                        st.markdown(f"**{key}**: `{value}`")
                    col_idx += 1
            else:
                # indicators is a list
                cols = st.columns(min(4, len(chain.indicators)))
                for i, indicator in enumerate(chain.indicators):
                    with cols[i % len(cols)]:
                        st.warning(f"🚨 {indicator}")

if __name__ == "__main__":
    main()
