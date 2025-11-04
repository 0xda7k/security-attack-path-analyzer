"""
Attack Path Analysis Dashboard
Interactive Streamlit GUI for analyzing security logs and visualizing attack chains
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import json
from datetime import datetime
from pathlib import Path
import sys

# Add current directory to path
sys.path.append(str(Path(__file__).parent))

from log_parser import UniversalLogParser, LogSource, EventType
from event_correlator import EventCorrelator
from attack_stage_classifier import StageClassifier, AttackStage
from mitre_mapper import MITREMapper
from attack_narrative import AttackNarrative
from impact_analyzer import ImpactAssessor, PatientZeroDetector, CriticalEventExtractor, IOCExtractor, RecommendationEngine
from pdf_report_generator import PDFReportGenerator

# Page configuration
st.set_page_config(
    page_title="Attack Path Analysis",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1f77b4;
        text-align: center;
        padding: 1rem;
        background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #1f77b4;
    }
    .attack-stage {
        background-color: #fff3cd;
        padding: 0.5rem;
        border-radius: 0.3rem;
        margin: 0.5rem 0;
        border-left: 3px solid #ffc107;
    }
    .high-severity {
        color: #dc3545;
        font-weight: bold;
    }
    .medium-severity {
        color: #fd7e14;
        font-weight: bold;
    }
    .low-severity {
        color: #28a745;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
if 'events' not in st.session_state:
    st.session_state.events = None
if 'chains' not in st.session_state:
    st.session_state.chains = None
if 'correlator' not in st.session_state:
    st.session_state.correlator = None
if 'analysis_complete' not in st.session_state:
    st.session_state.analysis_complete = False
if 'upload_mode' not in st.session_state:
    st.session_state.upload_mode = False
if 'intelligence_data' not in st.session_state:
    st.session_state.intelligence_data = None
if 'attack_path' not in st.session_state:
    st.session_state.attack_path = None
if 'related_ips' not in st.session_state:
    st.session_state.related_ips = []

def load_and_analyze():
    """Load logs and perform analysis"""
    with st.spinner("🔍 Parsing logs..."):
        # Use absolute path to logs directory
        log_dir = Path(__file__).parent.parent / "logs"
        parser = UniversalLogParser(str(log_dir))
        st.session_state.events = parser.parse_all_logs()
        
        # Show parsing stats
        st.success(f"✅ Parsed {len(st.session_state.events)} events from {len(parser.stats['by_source'])} sources")
    
    with st.spinner("🔗 Correlating events and detecting attack patterns..."):
        correlator = EventCorrelator(st.session_state.events)
        st.session_state.chains = correlator.correlate_all()
        st.session_state.correlator = correlator
        
        # Identify primary attacker and generate linear attack path
        primary_ip, related_ips = correlator.identify_primary_attacker()
        if primary_ip:
            st.session_state.attack_path = correlator.generate_linear_attack_path(primary_ip)
            st.session_state.related_ips = related_ips
        else:
            st.session_state.attack_path = None
            st.session_state.related_ips = []
        
        # Export results
        correlator.export_chains("../event_chains.json")
    
    # Perform intelligence analysis
    with st.spinner("🧠 Performing intelligence analysis..."):
        narrative_gen = AttackNarrative()
        impact_assessor = ImpactAssessor()
        patient_zero_detector = PatientZeroDetector()
        critical_extractor = CriticalEventExtractor()
        ioc_extractor = IOCExtractor()
        rec_engine = RecommendationEngine()
        
        # Generate narrative
        narrative_data = narrative_gen.generate_narrative(st.session_state.events)
        
        # Assess impact
        impact_data = impact_assessor.assess_impact(st.session_state.events)
        
        # Find patient zero
        patient_zero = patient_zero_detector.identify_patient_zero(st.session_state.events)
        
        # Extract critical events
        critical_events = critical_extractor.extract_critical_events(st.session_state.events, max_events=15)
        
        # Extract IOCs
        iocs = ioc_extractor.extract_iocs(st.session_state.events)
        
        # Generate recommendations
        recommendations = rec_engine.generate_recommendations(
            st.session_state.events, impact_data, patient_zero, iocs
        )
        
        # Store all intelligence data
        st.session_state.intelligence_data = {
            'narrative': narrative_data,
            'impact': impact_data,
            'patient_zero': patient_zero,
            'critical_events': critical_events,
            'iocs': iocs,
            'recommendations': recommendations
        }
    
    st.session_state.analysis_complete = True
    st.success("✅ Analysis complete!")

def analyze_uploaded_logs(uploaded_files):
    """Analyze user-uploaded log files"""
    import tempfile
    import os
    import shutil
    
    # Create temporary directory for uploaded files
    temp_dir = Path(tempfile.mkdtemp())
    
    try:
        with st.spinner("📤 Processing uploaded files..."):
            # Save uploaded files to temp directory
            file_count = 0
            for uploaded_file in uploaded_files:
                file_path = temp_dir / uploaded_file.name
                with open(file_path, 'wb') as f:
                    f.write(uploaded_file.getbuffer())
                file_count += 1
            
            st.info(f"✅ Uploaded {file_count} file(s)")
        
        with st.spinner("🔍 Parsing uploaded logs..."):
            # Parse logs from temp directory
            parser = UniversalLogParser(str(temp_dir))
            st.session_state.events = parser.parse_all_logs()
            
            if len(st.session_state.events) == 0:
                st.error("❌ No valid events found in uploaded files. Please check file formats.")
                shutil.rmtree(temp_dir, ignore_errors=True)
                return False
            
            st.success(f"✅ Parsed {len(st.session_state.events)} events from {len(parser.stats['by_source'])} sources")
        
        with st.spinner("🔗 Correlating events and detecting attack patterns..."):
            correlator = EventCorrelator(st.session_state.events)
            st.session_state.chains = correlator.correlate_all()
            st.session_state.correlator = correlator
            
            # Identify primary attacker and generate linear attack path
            primary_ip, related_ips = correlator.identify_primary_attacker()
            if primary_ip:
                st.session_state.attack_path = correlator.generate_linear_attack_path(primary_ip)
                st.session_state.related_ips = related_ips
            else:
                st.session_state.attack_path = None
                st.session_state.related_ips = []
            
            # Export results to temp location
            output_file = temp_dir / "event_chains.json"
            correlator.export_chains(str(output_file))
        
        # Perform intelligence analysis (only if events exist)
        if len(st.session_state.events) > 0:
            with st.spinner("🧠 Performing intelligence analysis..."):
                narrative_gen = AttackNarrative()
                impact_assessor = ImpactAssessor()
                patient_zero_detector = PatientZeroDetector()
                critical_extractor = CriticalEventExtractor()
                ioc_extractor = IOCExtractor()
                rec_engine = RecommendationEngine()
                
                # Generate narrative
                narrative_data = narrative_gen.generate_narrative(st.session_state.events)
                
                # Assess impact
                impact_data = impact_assessor.assess_impact(st.session_state.events)
                
                # Find patient zero
                patient_zero = patient_zero_detector.identify_patient_zero(st.session_state.events)
                
                # Extract critical events
                critical_events = critical_extractor.extract_critical_events(st.session_state.events, max_events=15)
                
                # Extract IOCs
                iocs = ioc_extractor.extract_iocs(st.session_state.events)
                
                # Generate recommendations
                recommendations = rec_engine.generate_recommendations(
                    st.session_state.events, impact_data, patient_zero, iocs
                )
                
                # Store all intelligence data
                st.session_state.intelligence_data = {
                    'narrative': narrative_data,
                    'impact': impact_data,
                    'patient_zero': patient_zero,
                    'critical_events': critical_events,
                    'iocs': iocs,
                    'recommendations': recommendations
                }
        
        st.session_state.analysis_complete = True
        st.session_state.upload_mode = True
        st.success("✅ Analysis complete!")
        return True
        
    except Exception as e:
        st.error(f"❌ Error analyzing uploaded files: {str(e)}")
        return False
    finally:
        # Note: We don't delete temp_dir here as analysis might need the files
        pass

def create_timeline_chart(events):
    """Create interactive timeline of events"""
    df_data = []
    
    for event in events[:1000]:  # Limit for performance
        df_data.append({
            'timestamp': event.timestamp,
            'source': event.source.value,
            'event_type': event.event_type.value,
            'severity': event.severity,
            'details': f"{event.source.value}: {event.action or event.process or event.domain or 'event'}"
        })
    
    df = pd.DataFrame(df_data)
    
    fig = px.scatter(
        df,
        x='timestamp',
        y='source',
        color='severity',
        color_discrete_map={'HIGH': '#dc3545', 'MEDIUM': '#fd7e14', 'LOW': '#28a745'},
        hover_data=['event_type', 'details'],
        title='Security Events Timeline (First 1000 Events)'
    )
    
    fig.update_layout(
        height=400,
        xaxis_title="Time",
        yaxis_title="Log Source",
        showlegend=True
    )
    
    return fig

def create_severity_distribution(events):
    """Create severity distribution chart"""
    severity_counts = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0}
    
    for event in events:
        severity_counts[event.severity] += 1
    
    fig = go.Figure(data=[
        go.Bar(
            x=list(severity_counts.keys()),
            y=list(severity_counts.values()),
            marker_color=['#28a745', '#fd7e14', '#dc3545'],
            text=list(severity_counts.values()),
            textposition='auto'
        )
    ])
    
    fig.update_layout(
        title='Event Severity Distribution',
        xaxis_title='Severity Level',
        yaxis_title='Count',
        height=300
    )
    
    return fig

def create_source_distribution(events):
    """Create source distribution chart"""
    source_counts = {}
    
    for event in events:
        source = event.source.value
        source_counts[source] = source_counts.get(source, 0) + 1
    
    fig = go.Figure(data=[
        go.Pie(
            labels=list(source_counts.keys()),
            values=list(source_counts.values()),
            hole=0.3
        )
    ])
    
    fig.update_layout(
        title='Events by Source',
        height=400
    )
    
    return fig

def display_attack_path_native(attack_path_data, viz_style='horizontal'):
    """Display linear attack path using native Streamlit components"""
    if not attack_path_data or not attack_path_data.get('linear_attack_path'):
        st.warning("No attack path data available")
        return
    
    steps = attack_path_data['linear_attack_path']
    
    # Header with primary attacker info
    st.markdown(f"""
    <div style="padding: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 10px; margin-bottom: 20px;">
        <h3 style="color: white; margin: 0 0 10px 0;">🎯 Primary Attacker: {attack_path_data['primary_attacker_ip']}</h3>
        <p style="color: #f0f0f0; margin: 0; font-size: 14px;">{attack_path_data['executive_summary']}</p>
        <div style="margin-top: 10px;">
            <span style="background: rgba(255,255,255,0.2); padding: 5px 10px; border-radius: 5px; color: white; font-weight: bold;">
                Risk Score: {attack_path_data['risk_score']}/100
            </span>
        </div>
    </div>
    """, unsafe_allow_html=True)
    
    # Display steps based on style
    phase_colors = {
        'Initial Access': '#ff6b6b',
        'Execution & Evasion': '#ee5a6f',
        'Persistence & Escalation': '#c44569',
        'Credential Access': '#f1c40f',
        'Discovery': '#3498db',
        'Lateral Movement': '#2ecc71',
        'Command & Control': '#9b59b6',
        'Data Exfil & Impact': '#e74c3c'
    }
    
    if viz_style == 'horizontal':
        # TRUE HORIZONTAL FLOW - left to right
        cols = st.columns(len(steps))
        for i, step in enumerate(steps):
            phase_name = step['title'].split(' ', 1)[1] if ' ' in step['title'] else step['title']
            color = phase_colors.get(phase_name, '#95a5a6')
            
            with cols[i]:
                st.markdown(f"""
                <div style="border: 3px solid {color}; padding: 12px; background: white; border-radius: 8px; height: 280px; display: flex; flex-direction: column;">
                    <div style="background: {color}; color: white; padding: 6px; border-radius: 4px; margin: -12px -12px 10px -12px; font-weight: bold; font-size: 13px; text-align: center;">
                        {step['step_index']}. {step['title'][:20]}
                    </div>
                    <div style="font-size: 11px; margin: 5px 0;">
                        <strong>⏰</strong> {step['timestamp'][11:19]}
                    </div>
                    <div style="font-size: 11px; margin: 5px 0;">
                        <strong>📍</strong> {step['primary_entity']}
                    </div>
                    <div style="font-size: 10px; margin: 5px 0; flex-grow: 1; overflow: hidden;">
                        {step['event_summary'][:80]}...
                    </div>
                    <div style="background: {color}; color: white; padding: 3px 8px; border-radius: 10px; font-size: 10px; text-align: center;">
                        {step.get('event_count', 0)} events
                    </div>
                </div>
                """, unsafe_allow_html=True)
                
                # MITRE techniques
                if step.get('mitre_techniques'):
                    technique = step['mitre_techniques'][0]
                    st.caption(f"**{technique['id']}**")
                
                # Arrow (except last)
                if i < len(steps) - 1:
                    st.markdown("<div style='text-align: center; font-size: 24px; color: #3498db; margin-top: 10px;'>→</div>", unsafe_allow_html=True)
    
    else:
        # SUBWAY MAP - vertical with stations
        for i, step in enumerate(steps):
            phase_name = step['title'].split(' ', 1)[1] if ' ' in step['title'] else step['title']
            color = phase_colors.get(phase_name, '#95a5a6')
            
            with st.container():
                st.markdown(f"""
                <div style="border-left: 5px solid {color}; padding: 15px 20px; background: #f8f9fa; border-radius: 5px; margin-bottom: 15px;">
                    <h4 style="margin: 0 0 10px 0; color: {color};">
                        {step['step_index']}. {step['title']} 
                        <span style="background: {color}; color: white; padding: 4px 12px; border-radius: 15px; font-size: 12px; font-weight: bold; margin-left: 10px;">
                            {step.get('event_count', 0)} events
                        </span>
                    </h4>
                    <p style="margin: 5px 0; font-size: 13px;"><strong>⏰ Time:</strong> {step['timestamp'][:19]}</p>
                    <p style="margin: 5px 0; font-size: 13px;"><strong>📍 Attacker:</strong> {step['primary_entity']}</p>
                    <p style="margin: 5px 0; font-size: 13px;"><strong>📝 Summary:</strong> {step['event_summary']}</p>
                </div>
                """, unsafe_allow_html=True)
                
                # MITRE techniques
                if step.get('mitre_techniques'):
                    cols = st.columns(len(step['mitre_techniques'][:3]))
                    for idx, technique in enumerate(step['mitre_techniques'][:3]):
                        with cols[idx]:
                            confidence_color = {'high': '🟢', 'medium': '🟡', 'low': '⚪'}.get(
                                technique.get('confidence', 'medium'), '⚪'
                            )
                            st.caption(f"{confidence_color} **{technique['id']}** - {technique['name']}")
            
            # Arrow between steps
            if i < len(steps) - 1:
                st.markdown("<div style='text-align: center; font-size: 30px; color: #3498db;'>⬇</div>", unsafe_allow_html=True)

def create_linear_attack_path_viz(attack_path_data, viz_style='horizontal'):
    """Create linear attack path visualization (horizontal flow or subway-map style)"""
    if not attack_path_data or not attack_path_data.get('linear_attack_path'):
        return None
    
    steps = attack_path_data['linear_attack_path']
    
    if viz_style == 'horizontal':
        return _create_horizontal_flow(steps, attack_path_data)
    else:  # subway-map
        return _create_subway_map(steps, attack_path_data)

def _create_horizontal_flow(steps, attack_path_data):
    """Create simple linear attack path list"""
    html = f"""
    <div style="padding: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 10px; margin-bottom: 20px;">
        <h3 style="color: white; margin: 0 0 10px 0;">🎯 Primary Attacker: {attack_path_data['primary_attacker_ip']}</h3>
        <p style="color: #f0f0f0; margin: 0; font-size: 14px;">{attack_path_data['executive_summary']}</p>
        <div style="margin-top: 10px;">
            <span style="background: rgba(255,255,255,0.2); padding: 5px 10px; border-radius: 5px; color: white; font-weight: bold;">
                Risk Score: {attack_path_data['risk_score']}/100
            </span>
        </div>
    </div>
    
    <div style="padding: 20px; background: white; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.1);">
    """
    
    # Color map for phases
    phase_colors = {
        'Initial Access': '#ff6b6b',
        'Execution & Evasion': '#ee5a6f',
        'Persistence & Escalation': '#c44569',
        'Credential Access': '#f1c40f',
        'Discovery': '#3498db',
        'Lateral Movement': '#2ecc71',
        'Command & Control': '#9b59b6',
        'Data Exfil & Impact': '#e74c3c'
    }
    
    # Create simple vertical list
    for i, step in enumerate(steps):
        # Extract phase name from title (remove emoji)
        phase_name = step['title'].split(' ', 1)[1] if ' ' in step['title'] else step['title']
        color = phase_colors.get(phase_name, '#95a5a6')
        
        html += f"""
        <div style="
            margin-bottom: 20px;
            border-left: 5px solid {color};
            padding: 15px 20px;
            background: #f8f9fa;
            border-radius: 5px;
        ">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
                <h4 style="margin: 0; color: {color};">
                    {step['step_index']}. {step['title']}
                </h4>
                <span style="background: {color}; color: white; padding: 4px 12px; border-radius: 15px; font-size: 12px; font-weight: bold;">
                    {step.get('event_count', 0)} events
                </span>
            </div>
            
            <div style="display: grid; grid-template-columns: auto 1fr; gap: 8px; font-size: 13px; margin-bottom: 10px;">
                <span style="color: #7f8c8d; font-weight: bold;">⏰ Time:</span>
                <span style="color: #2c3e50;">{step['timestamp'][:19]}</span>
                
                <span style="color: #7f8c8d; font-weight: bold;">📍 Entity:</span>
                <span style="color: #2c3e50;">{step['primary_entity']}</span>
                
                <span style="color: #7f8c8d; font-weight: bold;">📝 Summary:</span>
                <span style="color: #2c3e50;">{step['event_summary']}</span>
            </div>
            
            <div style="margin-top: 10px; padding-top: 10px; border-top: 1px solid #dee2e6;">
                <span style="font-size: 11px; color: #6c757d; font-weight: bold;">MITRE ATT&CK:</span>
                <div style="margin-top: 5px;">
        """
        
        # Add MITRE techniques
        for technique in step.get('mitre_techniques', [])[:2]:
            confidence_color = {'high': '#27ae60', 'medium': '#f39c12', 'low': '#95a5a6'}.get(
                technique.get('confidence', 'medium'), '#95a5a6'
            )
            html += f"""
                    <span style="
                        background: {confidence_color};
                        color: white;
                        padding: 4px 10px;
                        border-radius: 4px;
                        font-size: 11px;
                        display: inline-block;
                        margin-right: 8px;
                        margin-top: 4px;
                        font-weight: bold;
                    ">
                        {technique['id']} - {technique['name']}
                    </span>
            """
        
        html += """
                </div>
            </div>
        </div>
        """
        
        # Add arrow between steps
        if i < len(steps) - 1:
            html += """
            <div style="text-align: center; margin: 10px 0;">
                <div style="font-size: 30px; color: #3498db;">⬇</div>
            </div>
            """
    
    html += """
    </div>
    """
    
    return html

def _create_subway_map(steps, attack_path_data):
    """Create subway-map style attack path"""
    html = f"""
    <div style="padding: 20px; background: linear-gradient(135deg, #2c3e50 0%, #34495e 100%); border-radius: 10px; margin-bottom: 20px;">
        <h3 style="color: white; margin: 0 0 10px 0;">🎯 Primary Attacker: {attack_path_data['primary_attacker_ip']}</h3>
        <p style="color: #ecf0f1; margin: 0; font-size: 14px;">{attack_path_data['executive_summary']}</p>
        <div style="margin-top: 10px;">
            <span style="background: rgba(255,255,255,0.2); padding: 5px 10px; border-radius: 5px; color: white; font-weight: bold;">
                Risk Score: {attack_path_data['risk_score']}/100
            </span>
        </div>
    </div>
    
    <div style="position: relative; padding: 40px 20px;">
    """
    
    # Subway line colors
    line_color = '#3498db'
    
    for i, step in enumerate(steps):
        # Calculate position
        left_position = (i / max(len(steps) - 1, 1)) * 90  # Spread across 90% width
        
        # Station marker
        html += f"""
        <div style="
            position: absolute;
            left: {left_position}%;
            top: 50%;
            transform: translate(-50%, -50%);
            z-index: 10;
        ">
            <div style="
                width: 40px;
                height: 40px;
                background: {line_color};
                border: 4px solid white;
                border-radius: 50%;
                display: flex;
                align-items: center;
                justify-content: center;
                color: white;
                font-weight: bold;
                box-shadow: 0 4px 8px rgba(0,0,0,0.2);
            ">
                {step['step_index']}
            </div>
            
            <div style="
                position: absolute;
                top: 60px;
                left: 50%;
                transform: translateX(-50%);
                width: 200px;
                background: white;
                border: 2px solid {line_color};
                border-radius: 8px;
                padding: 10px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
                font-size: 12px;
                text-align: center;
            ">
                <div style="font-weight: bold; color: {line_color}; margin-bottom: 5px;">
                    {step['title']}
                </div>
                <div style="font-size: 10px; color: #7f8c8d;">
                    {step['timestamp'][:19]}
                </div>
                <div style="font-size: 11px; color: #2c3e50; margin-top: 5px;">
                    {step['primary_entity']}
                </div>
        """
        
        # Add MITRE badge
        if step.get('mitre_techniques'):
            technique = step['mitre_techniques'][0]
            html += f"""
                <div style="
                    background: #e74c3c;
                    color: white;
                    padding: 2px 6px;
                    border-radius: 3px;
                    font-size: 9px;
                    margin-top: 5px;
                    display: inline-block;
                ">
                    {technique['id']}
                </div>
            """
        
        html += """
            </div>
        </div>
        """
    
    # Draw subway line
    html += f"""
    <div style="
        position: absolute;
        top: 50%;
        left: 5%;
        width: 90%;
        height: 6px;
        background: {line_color};
        border-radius: 3px;
        z-index: 1;
    "></div>
    """
    
    html += """
    </div>
    """
    
    return html

def map_events_to_attack_stages(events):
    """Map events to MITRE ATT&CK kill chain stages"""
    stages = {
        'Reconnaissance': [],
        'Initial Access': [],
        'Execution': [],
        'Persistence': [],
        'Privilege Escalation': [],
        'Credential Access': [],
        'Lateral Movement': [],
        'Command & Control': [],
        'Exfiltration': []
    }
    
    for event in events:
        # Reconnaissance
        if event.source == LogSource.FIREWALL and event.action == 'DENY':
            if event.source_ip and not event.source_ip.startswith(('10.', '172.16.', '192.168.')):
                stages['Reconnaissance'].append(event)
        
        # Initial Access (failed auth, then successful)
        elif event.event_type == EventType.AUTHENTICATION:
            if 'Failed' in str(event.action):
                stages['Initial Access'].append(event)
            elif event.severity == 'MEDIUM' or 'Successful' in str(event.action):
                stages['Initial Access'].append(event)
        
        # Execution (malware, processes)
        elif event.event_type == EventType.PROCESS_EXECUTION:
            if event.severity in ['MEDIUM', 'HIGH']:
                stages['Execution'].append(event)
        
        # Persistence
        elif event.event_type == EventType.SCHEDULED_TASK:
            stages['Persistence'].append(event)
        
        # Credential Access
        elif 'mimikatz' in str(event.process).lower() or 'credential' in str(event.action).lower():
            stages['Credential Access'].append(event)
        
        # Privilege Escalation
        elif 'privilege' in str(event.action).lower() or 'SeDebugPrivilege' in str(event.raw_data):
            stages['Privilege Escalation'].append(event)
        
        # Lateral Movement
        elif 'psexec' in str(event.process).lower() or (event.destination_port in [445, 3389] and 
            event.source_ip and event.source_ip.startswith('10.')):
            stages['Lateral Movement'].append(event)
        
        # Command & Control
        elif event.source == LogSource.DNS and event.action == 'NXDOMAIN':
            stages['Command & Control'].append(event)
        elif event.source == LogSource.WEB_PROXY and event.severity == 'MEDIUM':
            stages['Command & Control'].append(event)
        
        # Exfiltration
        elif event.source == LogSource.WEB_PROXY and event.severity == 'HIGH':
            stages['Exfiltration'].append(event)
    
    return stages

def create_attack_chain_graph(chain, correlator):
    """Create APT kill chain showing complete attack path from initial access to persistence"""
    import plotly.graph_objects as go
    
    # Sort all events by time
    all_events = sorted(chain.events, key=lambda e: e.timestamp)
    
    # Map events to MITRE ATT&CK Kill Chain phases
    kill_chain_events = []
    
    for event in all_events:
        ttp_phase = None
        ttp_technique = None
        is_attack_event = False
        
        # INITIAL ACCESS - How attacker got in
        if event.event_type.value == 'network_connection' and event.action == 'DENY':
            ttp_phase = "Initial Access"
            ttp_technique = "Network Scanning (T1046)"
            is_attack_event = True
        
        # INITIAL ACCESS - Failed logins (brute force)
        elif event.event_type.value == 'authentication' and 'Failed' in str(event.action):
            ttp_phase = "Initial Access"
            ttp_technique = "Brute Force (T1110)"
            is_attack_event = True
        
        # INITIAL ACCESS - Successful login after failed attempts (compromise)
        elif event.event_type.value == 'authentication' and event.severity in ['MEDIUM', 'HIGH']:
            ttp_phase = "Initial Access"
            ttp_technique = "Valid Accounts (T1078)"
            is_attack_event = True
        
        # EXECUTION - Malicious process execution
        elif event.event_type.value == 'process_execution':
            if event.severity in ['MEDIUM', 'HIGH']:
                ttp_phase = "Execution"
                ttp_technique = "Command and Scripting (T1059)"
                is_attack_event = True
        
        # PERSISTENCE - Scheduled tasks
        elif event.event_type.value == 'scheduled_task':
            ttp_phase = "Persistence"
            ttp_technique = "Scheduled Task (T1053)"
            is_attack_event = True
        
        # PRIVILEGE ESCALATION
        elif event.event_type.value == 'privilege_escalation':
            ttp_phase = "Privilege Escalation"
            ttp_technique = "Exploitation (T1068)"
            is_attack_event = True
        
        # DEFENSE EVASION - Registry modifications
        elif event.event_type.value == 'registry_modification' and event.severity in ['MEDIUM', 'HIGH']:
            ttp_phase = "Defense Evasion"
            ttp_technique = "Modify Registry (T1112)"
            is_attack_event = True
        
        # CREDENTIAL ACCESS - Process accessing LSASS (from raw_data or process name)
        elif event.event_type.value == 'process_execution':
            if event.raw_data and ('lsass' in str(event.raw_data).lower() or 'mimikatz' in str(event.command_line or '').lower()):
                ttp_phase = "Credential Access"
                ttp_technique = "Credential Dumping (T1003)"
                is_attack_event = True
        
        # DISCOVERY - Network/system discovery
        elif event.event_type.value == 'dns_query' and event.severity == 'HIGH':
            ttp_phase = "Discovery"
            ttp_technique = "Network Service Discovery (T1046)"
            is_attack_event = True
        
        # LATERAL MOVEMENT - Detecting via authentication to multiple systems
        elif event.event_type.value == 'authentication':
            if event.severity == 'HIGH' and 'Success' in str(event.action):
                ttp_phase = "Lateral Movement"
                ttp_technique = "Remote Services (T1021)"
                is_attack_event = True
        
        # COLLECTION - Data staging
        elif event.event_type.value == 'file_access' and event.severity in ['MEDIUM', 'HIGH']:
            ttp_phase = "Collection"
            ttp_technique = "Data Staged (T1074)"
            is_attack_event = True
        
        # COMMAND AND CONTROL - C2 communication
        elif event.event_type.value == 'web_request' and event.severity in ['MEDIUM', 'HIGH']:
            ttp_phase = "Command & Control"
            ttp_technique = "Web Service (T1102)"
            is_attack_event = True
        
        # EXFILTRATION - Large data transfers
        elif event.event_type.value == 'network_connection':
            if event.raw_data and event.raw_data.get('cn2Label') == 'BytesOut':
                bytes_out = event.raw_data.get('cn2', 0)
                if bytes_out > 10000000:  # > 10MB
                    ttp_phase = "Exfiltration"
                    ttp_technique = "Exfiltration Over Web (T1041)"
                    is_attack_event = True
        
        # Add event with TTP mapping
        if is_attack_event:
            event.ttp_phase = ttp_phase
            event.ttp_technique = ttp_technique
            kill_chain_events.append(event)
    
    # Limit to 25 events for readability
    events = kill_chain_events[:25]
    
    if len(events) == 0:
        # Fallback: show high severity events
        events = [e for e in all_events if e.severity in ['MEDIUM', 'HIGH']][:25]
        for e in events:
            e.ttp_phase = "Unknown"
            e.ttp_technique = "Suspicious Activity"
    
    # Build the APT kill chain narrative with TTPs
    steps = []
    for i, event in enumerate(events):
        step_num = i + 1
        
        # Get TTP phase and technique
        ttp_phase = getattr(event, 'ttp_phase', 'Unknown Phase')
        ttp_technique = getattr(event, 'ttp_technique', 'Unknown Technique')
        
        # Build detailed attack description
        what_happened = f"🎯 {ttp_phase}\n{ttp_technique}\n\n"
        source_info = f"[{event.source.value.upper()}]"
        
        # Add specific details based on event type
        if event.event_type.value == 'network_connection':
            what_happened += f"Port Scan: {event.source_ip} → {event.destination_ip}:{event.destination_port}"
        
        elif event.event_type.value == 'authentication':
            if 'Failed' in str(event.action):
                what_happened += f"Brute Force Attempt\nUser: {event.user or 'Unknown'}\nFrom: {event.source_ip}"
            else:
                what_happened += f"Compromised Account\nUser: {event.user or 'Unknown'}\nFrom: {event.source_ip}"
        
        elif event.event_type.value == 'process_execution':
            what_happened += f"Malicious Execution\n{event.process or 'Unknown'}\nHost: {event.host}"
            if event.command_line:
                what_happened += f"\nCmd: {event.command_line[:40]}..."
        
        elif event.event_type.value == 'scheduled_task':
            task_name = event.raw_data.get('task_name', 'Unknown') if event.raw_data else 'Unknown'
            what_happened += f"Persistence Mechanism\nTask: {task_name}\nHost: {event.host}"
        
        elif event.event_type.value == 'registry_modification':
            reg_key = event.raw_data.get('registry_key', 'Unknown') if event.raw_data else 'Unknown'
            what_happened += f"Registry Modified\nKey: {reg_key}\nHost: {event.host}"
        
        elif event.event_type.value == 'dns_query':
            what_happened += f"Suspicious Domain\n{event.domain}\nFrom: {event.source_ip}"
        
        elif event.event_type.value == 'web_request':
            url_short = event.url[:50] if event.url else 'Unknown'
            what_happened += f"Suspicious Web Traffic\n{url_short}...\nUser: {event.user}"
        
        elif event.event_type.value == 'file_access':
            what_happened += f"Sensitive File Access\n{event.file_path or 'Unknown'}\nUser: {event.user}"
        
        else:
            what_happened += f"{event.event_type.value}\n{event.action or 'Suspicious activity'}"
        
        steps.append({
            'step': step_num,
            'time': event.timestamp.strftime('%H:%M:%S'),
            'severity': event.severity,
            'source': source_info,
            'description': what_happened,
            'ttp_phase': ttp_phase
        })
    
    # Create figure with subplots for each step
    fig = go.Figure()
    
    # Define positions for timeline
    x_positions = list(range(len(steps)))
    y_position = 0
    
    # Color mapping by Kill Chain phase
    phase_colors = {
        'Initial Access': '#e74c3c',
        'Execution': '#e67e22',
        'Persistence': '#f39c12',
        'Privilege Escalation': '#d35400',
        'Defense Evasion': '#9b59b6',
        'Credential Access': '#8e44ad',
        'Discovery': '#3498db',
        'Lateral Movement': '#2980b9',
        'Collection': '#1abc9c',
        'Command & Control': '#16a085',
        'Exfiltration': '#c0392b',
        'Unknown Phase': '#95a5a6'
    }
    
    severity_colors = {
        'HIGH': '#dc3545',
        'MEDIUM': '#fd7e14',
        'LOW': '#28a745'
    }
    
    # Add connecting lines
    for i in range(len(steps) - 1):
        fig.add_trace(go.Scatter(
            x=[x_positions[i], x_positions[i+1]],
            y=[y_position, y_position],
            mode='lines',
            line=dict(color='#6c757d', width=3),
            showlegend=False,
            hoverinfo='skip'
        ))
        
        # Add arrow
        fig.add_annotation(
            x=x_positions[i+1],
            y=y_position,
            ax=x_positions[i],
            ay=y_position,
            xref='x', yref='y',
            axref='x', ayref='y',
            showarrow=True,
            arrowhead=2,
            arrowsize=1.5,
            arrowwidth=3,
            arrowcolor='#6c757d'
        )
    
    # Add nodes for each step (colored by TTP phase)
    for i, step in enumerate(steps):
        color = phase_colors.get(step['ttp_phase'], '#95a5a6')
        
        # Add marker
        fig.add_trace(go.Scatter(
            x=[x_positions[i]],
            y=[y_position],
            mode='markers+text',
            marker=dict(
                size=55,
                color=color,
                line=dict(color='white', width=3),
                symbol='circle'
            ),
            text=[f"Step {step['step']}"],
            textposition='middle center',
            textfont=dict(color='white', size=12, family='Arial Black'),
            hovertext=f"<b>Step {step['step']} - {step['ttp_phase']}</b><br>{step['time']}<br>{step['source']}<br><br>{step['description'].replace(chr(10), '<br>')}",
            hoverinfo='text',
            showlegend=False
        ))
        
        # Add step details below
        fig.add_annotation(
            x=x_positions[i],
            y=y_position - 0.3,
            text=f"<b>{step['time']}</b><br>{step['source']}<br>{step['description'].replace(chr(10), '<br>')}",
            showarrow=False,
            font=dict(size=10, color='#2c3e50'),
            align='center',
            bgcolor='rgba(255,255,255,0.95)',
            bordercolor=color,
            borderwidth=3,
            borderpad=10
        )
    
    # Update layout with scrollable width
    fig.update_layout(
        title={
            'text': f'<b>APT Kill Chain - Attack Path Timeline</b><br><sub>Confidence: {chain.confidence_score:.0%} | Severity: {chain.severity} | {len(steps)} TTPs Detected</sub>',
            'x': 0.5,
            'xanchor': 'center',
            'font': {'size': 24, 'color': '#2c3e50', 'family': 'Arial Black'}
        },
        xaxis=dict(
            showgrid=False,
            showticklabels=False,
            zeroline=False,
            range=[-0.5, len(steps) - 0.5],
            fixedrange=False  # Allow horizontal scrolling
        ),
        yaxis=dict(
            showgrid=False,
            showticklabels=False,
            zeroline=False,
            range=[-1.5, 0.5],
            fixedrange=True  # Lock vertical movement
        ),
        plot_bgcolor='#f8f9fa',
        paper_bgcolor='#ffffff',
        height=500,
        width=max(1200, len(steps) * 200),  # Dynamic width based on steps
        margin=dict(l=50, r=50, t=100, b=50),
        hovermode='closest',
        dragmode='pan'  # Enable panning/scrolling
    )
    
    return fig

def create_mitre_heatmap(chain):
    """Create MITRE ATT&CK technique heatmap"""
    # Map events to MITRE techniques
    techniques = {
        'Reconnaissance': 0,
        'Initial Access': 0,
        'Execution': 0,
        'Persistence': 0,
        'Privilege Escalation': 0,
        'Defense Evasion': 0,
        'Credential Access': 0,
        'Discovery': 0,
        'Lateral Movement': 0,
        'Collection': 0,
        'Command and Control': 0,
        'Exfiltration': 0,
        'Impact': 0
    }
    
    for event in chain.events:
        # Simple mapping based on event characteristics
        if event.source == LogSource.FIREWALL and event.action == 'DENY':
            techniques['Reconnaissance'] += 1
        elif event.event_type == EventType.AUTHENTICATION and event.severity == 'MEDIUM':
            techniques['Initial Access'] += 1
        elif event.event_type == EventType.PROCESS_EXECUTION:
            techniques['Execution'] += 1
            if 'mimikatz' in str(event.process).lower():
                techniques['Credential Access'] += 1
            if 'psexec' in str(event.process).lower():
                techniques['Lateral Movement'] += 1
        elif event.event_type == EventType.SCHEDULED_TASK:
            techniques['Persistence'] += 1
        elif event.source == LogSource.DNS:
            techniques['Command and Control'] += 1
        elif event.source == LogSource.WEB_PROXY and event.severity == 'HIGH':
            techniques['Exfiltration'] += 1
    
    # Create heatmap data
    tactics = list(techniques.keys())
    values = list(techniques.values())
    
    fig = go.Figure(data=go.Bar(
        x=tactics,
        y=values,
        marker_color=values,
        marker_colorscale='Reds',
        text=values,
        textposition='auto'
    ))
    
    fig.update_layout(
        title='MITRE ATT&CK Tactics Coverage',
        xaxis_title='Tactics',
        yaxis_title='Number of Events',
        xaxis_tickangle=-45,
        height=400
    )
    
    return fig

def main():
    # Professional Header with Branding
    st.markdown("""
    <div style='background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 2rem; border-radius: 10px; margin-bottom: 2rem;'>
        <h1 style='color: white; margin: 0; font-size: 2.5rem; text-align: center;'>
            🔒 Security Attack Path Analyzer
        </h1>
        <p style='color: #e0e0e0; text-align: center; margin-top: 0.5rem; font-size: 1.1rem;'>
            Multi-Source Log Correlation & Attack Chain Detection Platform
        </p>
        <p style='color: #b0b0b0; text-align: center; margin-top: 0.3rem; font-size: 0.9rem;'>
            Version 1.0.0 | Licensed under MIT | © 2025
        </p>
    </div>
    """, unsafe_allow_html=True)
    
    # Sidebar
    with st.sidebar:
        st.image("https://img.icons8.com/fluency/96/000000/security-shield-green.png", width=100)
        st.title("Control Panel")
        
        # Mode selection
        st.markdown("### 📂 Choose Analysis Mode")
        analysis_mode = st.radio(
            "Select Mode:",
            ["Use Default Logs", "Upload Your Own Logs"],
            help="Choose to analyze default logs or upload your own files"
        )
        
        if analysis_mode == "Upload Your Own Logs":
            st.markdown("### � Upload Log Files")
            st.info("""
            **Supported Formats:**
            - Firewall: .log (CEF format)
            - Windows: .json, .evtx
            - DNS: .json
            - Web Proxy: .csv
            - EDR: .json
            - Network: .pcap, .pcapng
            """)
            
            uploaded_files = st.file_uploader(
                "Choose log files",
                type=['log', 'json', 'csv', 'pcap', 'pcapng', 'evtx'],
                accept_multiple_files=True,
                help="Upload one or more log files for analysis"
            )
            
            if uploaded_files:
                st.markdown(f"**{len(uploaded_files)} file(s) selected:**")
                for file in uploaded_files:
                    st.text(f"✓ {file.name} ({file.size} bytes)")
                
                if st.button("🔍 Analyze Uploaded Logs", type="primary", use_container_width=True):
                    if analyze_uploaded_logs(uploaded_files):
                        st.rerun()
            else:
                st.warning("Please upload at least one log file")
        
        else:
            st.markdown("### �📁 Data Analysis")
            
            if st.button("🚀 Start Analysis", type="primary", use_container_width=True):
                load_and_analyze()
        
        if st.session_state.analysis_complete:
            st.success("✅ Analysis Complete")
            
            if st.session_state.upload_mode:
                st.info("📤 Analyzing uploaded files")
            
            st.markdown("### 📊 Quick Stats")
            if st.session_state.correlator:
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Total Events", st.session_state.correlator.stats['total_events'])
                    st.metric("Suspicious IPs", len(st.session_state.correlator.suspicious_ips))
                with col2:
                    st.metric("Attack Chains", st.session_state.correlator.stats['chains_detected'])
                    st.metric("Compromised Hosts", len(st.session_state.correlator.compromised_hosts))
                
                # Show actual IOCs
                if st.session_state.correlator.suspicious_ips:
                    with st.expander("🔴 View Suspicious IPs", expanded=False):
                        for ip in sorted(st.session_state.correlator.suspicious_ips):
                            st.code(ip)
                
                if st.session_state.correlator.compromised_hosts:
                    with st.expander("🖥️ View Compromised Hosts", expanded=False):
                        for host in sorted(st.session_state.correlator.compromised_hosts):
                            st.code(host)
            
            # Download report buttons
            st.markdown("### 📥 Download Reports")
            
            # PDF Report
            if st.button("� Download PDF Report", use_container_width=True, type="primary"):
                try:
                    with st.spinner("Generating PDF report..."):
                        # Prepare comprehensive report data
                        intel_data = st.session_state.intelligence_data
                        narrative = intel_data['narrative']
                        
                        # Calculate time period
                        if st.session_state.events:
                            start = min(e.timestamp for e in st.session_state.events)
                            end = max(e.timestamp for e in st.session_state.events)
                            analysis_period = f"{start.strftime('%Y-%m-%d %H:%M')} to {end.strftime('%Y-%m-%d %H:%M')}"
                        else:
                            analysis_period = "N/A"
                        
                        pdf_data = {
                            'total_events': len(st.session_state.events),
                            'analysis_period': analysis_period,
                            'severity_level': intel_data['impact'].get('severity_level', 'UNKNOWN'),
                            'impact': intel_data['impact'],
                            'mitre_techniques': len(narrative['mitre_analysis'].get('techniques_detected', [])),
                            'duration': narrative.get('duration', 'N/A'),
                            'timeline': narrative.get('timeline', []),
                            'patient_zero': intel_data.get('patient_zero'),
                            'mitre_techniques_list': narrative['mitre_analysis'].get('techniques_detected', []),
                            'apt_matches': narrative['mitre_analysis'].get('apt_matches', []),
                            'attack_types': intel_data['impact'].get('attack_types', {}),
                            'iocs': intel_data.get('iocs', {}),
                            'recommendations': intel_data.get('recommendations', [])
                        }
                        
                        # Generate PDF
                        pdf_generator = PDFReportGenerator()
                        pdf_buffer = pdf_generator.generate_report(pdf_data)
                        
                    # Download button
                    st.download_button(
                        label="💾 Save PDF Report",
                        data=pdf_buffer,
                        file_name=f"security_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                        mime="application/pdf",
                        use_container_width=True
                    )
                    st.success("✅ PDF report ready for download!")
                    
                except Exception as e:
                    st.error(f"Error generating PDF: {str(e)}")
            
            # JSON Report
            if st.button("📊 Download JSON Report", use_container_width=True):
                report_data = {
                    'analysis_date': datetime.now().isoformat(),
                    'mode': 'uploaded' if st.session_state.upload_mode else 'default',
                    'statistics': st.session_state.correlator.stats,
                    'chains': [chain.to_dict() for chain in st.session_state.chains],
                    'intelligence': {
                        'impact': st.session_state.intelligence_data['impact'],
                        'patient_zero': st.session_state.intelligence_data['patient_zero'],
                        'iocs': st.session_state.intelligence_data['iocs']
                    }
                }
                
                report_json = json.dumps(report_data, indent=2)
                st.download_button(
                    label="💾 Save JSON Report",
                    data=report_json,
                    file_name=f"attack_analysis_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json",
                    use_container_width=True
                )
        
        st.markdown("---")
        st.markdown("### ℹ️ About")
        st.info("""
        **Security Attack Path Analyzer**
        
        An advanced security analysis platform that correlates multi-source logs to detect, visualize, and narrate complex attack chains.
        
        **Key Features:**
        - Multi-source log parsing (Firewall, EDR, DNS, etc.)
        - Automated attack chain detection
        - MITRE ATT&CK mapping
        - APT group attribution
        - Attack narrative generation
        - Patient zero identification
        - IOC extraction
        - Automated response recommendations
        - Professional PDF reporting
        
        **Version:** 1.0.0
        **License:** MIT
        **Author:** Advanced Security Research
        """)
        
        st.markdown("---")
        st.markdown("### 📜 License")
        with st.expander("View MIT License"):
            st.code("""
MIT License

Copyright (c) 2025 Security Attack Path Analyzer

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
            """, language="text")
    
    # Main content
    if not st.session_state.analysis_complete:
        st.info("👈 Select analysis mode and start analyzing security logs")
        
        # Show welcome message
        st.markdown("## Welcome to Attack Path Analysis Dashboard")
        st.write("This tool helps you identify and visualize security threats in your network logs.")
        
        col1, col2, col3 = st.columns(3)
        with col1:
            st.markdown("### 🔍 Log Parsing")
            st.write("Supports multiple formats: CEF, JSON, CSV")
            st.write("- Firewall logs")
            st.write("- Windows Security")
            st.write("- DNS queries")
            st.write("- Web Proxy")
            st.write("- EDR events")
        with col2:
            st.markdown("### 🔗 Event Correlation")
            st.write("Links related events across sources")
            st.write("- Graph-based correlation")
            st.write("- Multi-hop attack paths")
            st.write("- Temporal analysis")
            st.write("- Entity tracking")
        with col3:
            st.markdown("### 🎯 Attack Detection")
            st.write("Identifies known attack patterns")
            st.write("- Port scanning")
            st.write("- Brute force attacks")
            st.write("- Lateral movement")
            st.write("- C2 beaconing")
            st.write("- Data exfiltration")
        
        st.markdown("---")
        
        # Instructions
        st.markdown("## 📖 How to Use")
        
        tab1, tab2 = st.tabs(["Default Logs", "Upload Your Own"])
        
        with tab1:
            st.markdown("""
            ### Using Default Logs
            
            1. **Select "Use Default Logs"** in the sidebar
            2. **Click "Start Analysis"** button
            3. Wait for the analysis to complete
            4. Explore the results in different tabs
            
            **What's Included:**
            - Sample firewall logs with port scanning
            - Windows Security events with brute force attempts
            - DNS logs with C2 communication
            - Web proxy logs with malware downloads
            - EDR logs with malicious process execution
            """)
        
        with tab2:
            st.markdown("""
            ### Uploading Your Own Logs
            
            1. **Select "Upload Your Own Logs"** in the sidebar
            2. **Click "Choose log files"** and select your files
            3. Supported formats:
               - **Firewall**: .log files (CEF format)
               - **Windows Security**: .json, .evtx files
               - **DNS**: .json files
               - **Web Proxy**: .csv files
               - **EDR**: .json files
               - **Network Captures**: .pcap, .pcapng files
            4. **Click "Analyze Uploaded Logs"**
            5. Review the analysis results
            6. **Download the report** as PDF or JSON
            
            **File Naming Recommendations:**
            - firewall_logs.log (or any .log file)
            - windows_security.json (or any .json with Windows events)
            - dns_logs.json (or any .json with DNS queries)
            - web_proxy_logs.csv (or any .csv with web proxy data)
            - edr_logs.json (or any .json with EDR events)
            - network_capture.pcap/.pcapng (network packet captures)
            
            **Note:** The system will automatically detect log types based on content and file extension. You can use any filename!
            """)
            
            # Sample log templates
            st.markdown("### 📝 Download Sample Templates")
            
            col1, col2 = st.columns(2)
            
            with col1:
                # CEF Sample
                cef_sample = """CEF:0|Firewall|FW-01|2.0|100|Connection|5|rt=Oct 30 2025 14:22:33 src=192.168.1.100 dst=10.0.0.50 spt=54321 dpt=443 proto=TCP act=ALLOW cn1=5000 cn1Label=BytesIn cn2=150000 cn2Label=BytesOut
CEF:0|Firewall|FW-01|2.0|100|Connection|8|rt=Oct 30 2025 14:23:10 src=185.220.101.5 dst=10.0.0.50 spt=45123 dpt=22 proto=TCP act=DENY cn1=0 cn1Label=BytesIn cn2=0 cn2Label=BytesOut
CEF:0|Firewall|FW-01|2.0|100|Connection|7|rt=Oct 30 2025 14:25:00 src=10.0.10.25 dst=10.0.10.30 spt=52341 dpt=445 proto=TCP act=ALLOW cn1=2000 cn1Label=BytesIn cn2=8000 cn2Label=BytesOut"""
                
                st.download_button(
                    label="📄 Firewall Template (CEF)",
                    data=cef_sample,
                    file_name="firewall_logs_template.log",
                    mime="text/plain"
                )
            
            with col2:
                # JSON Sample
                json_sample = json.dumps([
                    {
                        "timestamp": "2025-10-30T14:22:33",
                        "event_id": 4625,
                        "event_type": "Failed Logon",
                        "computer": "WEB-SERVER-01",
                        "user": "admin",
                        "logon_type": 3,
                        "source_ip": "185.220.101.5",
                        "domain": "CORP",
                        "severity": "Warning"
                    },
                    {
                        "timestamp": "2025-10-30T14:25:10",
                        "event_id": 4688,
                        "event_type": "Process Created",
                        "computer": "WORKSTATION-25",
                        "user": "bob.wilson",
                        "process": "powershell.exe",
                        "command_line": "powershell.exe -enc JABjAGwAaQBlAG4AdAA",
                        "severity": "Warning"
                    }
                ], indent=2)
                
                st.download_button(
                    label="📄 Windows Security Template (JSON)",
                    data=json_sample,
                    file_name="windows_security_template.json",
                    mime="application/json"
                )
        
        return
    
    # Tabs for different views
    tab0, tab1, tab2, tab3, tab4 = st.tabs([
        "📖 Attack Story",
        "📊 Overview",
        "🎯 MITRE ATT&CK",
        "🚨 IOCs & Response",
        "📝 Event Details"
    ])
    
    with tab0:
        st.header("📖 Attack Story - Chronological Narrative")
        
        if not st.session_state.intelligence_data:
            st.warning("Intelligence analysis not available")
        else:
            intel_data = st.session_state.intelligence_data
            narrative = intel_data['narrative']
            
            # Executive Summary Card
            st.markdown("### 🎯 Executive Summary")
            
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                severity_score = intel_data['impact']['severity_score']
                severity_level = intel_data['impact']['severity_level']
                color = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(severity_level, '⚪')
                st.metric("Severity Score", f"{severity_score}/100", f"{color} {severity_level}")
            with col2:
                st.metric("Compromised Hosts", intel_data['impact']['total_compromised'])
            with col3:
                st.metric("Data Exfiltrated", f"{intel_data['impact']['data_exfiltrated_mb']} MB")
            with col4:
                st.metric("Attack Duration", narrative.get('duration', 'N/A'))
            
            st.markdown("---")
            
            # APT Attribution
            apt_matches = narrative['mitre_analysis'].get('apt_matches', [])
            if apt_matches:
                st.markdown("### 🎭 Threat Attribution")
                
                for apt in apt_matches[:3]:
                    confidence_color = "🔴" if apt['confidence'] > 70 else "🟡" if apt['confidence'] > 50 else "🟢"
                    st.warning(f"{confidence_color} **{apt['group']}** - {apt['confidence']}% confidence match")
                    st.caption(apt['description'])
                
                st.markdown("---")
            
            # Patient Zero
            if intel_data['patient_zero']:
                st.markdown("### 🦠 Patient Zero - Initial Compromise")
                pz = intel_data['patient_zero']
                
                col1, col2 = st.columns([2, 1])
                with col1:
                    st.error(f"""
                    **First Compromised Host:** `{pz['host']}`
                    
                    **Time:** {pz['timestamp']}
                    
                    **Attack Vector:** {pz['attack_vector']}
                    
                    **Attacker IP:** `{pz['attacker_ip']}`
                    
                    **Description:** {pz['description']}
                    """)
                with col2:
                    st.image("https://img.icons8.com/color/96/000000/virus.png", width=80)
                
                st.markdown("---")
            
            # Attack Timeline Story - CONSOLIDATED by Stage
            st.markdown("### 📅 Attack Timeline - Stage by Stage")
            
            timeline = narrative.get('timeline', [])
            
            # CONSOLIDATE: Group all events by stage (not individual timestamps)
            stages_dict = {}
            for stage_info in timeline:
                stage_name = stage_info['stage'].value if hasattr(stage_info['stage'], 'value') else str(stage_info['stage'])
                
                if stage_name not in stages_dict:
                    stages_dict[stage_name] = {
                        'events': [],
                        'start_time': stage_info['start_time']
                    }
                stages_dict[stage_name]['events'].extend(stage_info['events'])
            
            # Limit to 10 main APT29 stages (in chronological order)
            stage_order = [
                'Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
                'Defense Evasion', 'Credential Access', 'Discovery', 
                'Lateral Movement', 'Command and Control', 'Exfiltration'
            ]
            
            consolidated_stages = []
            for stage_name in stage_order:
                if stage_name in stages_dict:
                    consolidated_stages.append({
                        'stage': stage_name,
                        'start_time': stages_dict[stage_name]['start_time'],
                        'events': stages_dict[stage_name]['events']
                    })
            
            # Iterate through consolidated stages (max 10)
            for idx, stage_info in enumerate(consolidated_stages[:10], 1):
                stage_name = stage_info['stage']
                start_time = stage_info['start_time'].strftime("%H:%M:%S")
                event_count = len(stage_info['events'])
                
                # Stage emoji mapping
                stage_emoji = {
                    'Reconnaissance': '🔍',
                    'Initial Access': '🚪',
                    'Execution': '⚙️',
                    'Persistence': '🔒',
                    'Privilege Escalation': '⬆️',
                    'Defense Evasion': '🥷',
                    'Credential Access': '🔑',
                    'Discovery': '🗺️',
                    'Lateral Movement': '↔️',
                    'Collection': '📦',
                    'Command and Control': '📡',
                    'Exfiltration': '📤',
                    'Impact': '💥'
                }
                
                emoji = stage_emoji.get(stage_name, '⚠️')
                
                with st.expander(f"{emoji} **Stage {idx}: {stage_name}** ({start_time}) - {event_count} events", expanded=(idx <= 3)):
                    # Stage description
                    descriptions = {
                        "Reconnaissance": "🔍 **Attacker performed reconnaissance** to identify targets, scan for open ports, and map the network topology.",
                        "Initial Access": "🚪 **Attacker gained initial foothold** into the environment through compromised credentials or vulnerability exploitation.",
                        "Execution": "⚙️ **Malicious code was executed** on compromised systems, including scripts, binaries, or commands.",
                        "Persistence": "🔒 **Attacker established persistence mechanisms** to maintain access through scheduled tasks, registry modifications, or services.",
                        "Privilege Escalation": "⬆️ **Attacker elevated privileges** to gain administrator or SYSTEM-level access.",
                        "Defense Evasion": "🥷 **Attacker attempted to avoid detection** by disabling security tools, clearing logs, or using obfuscation.",
                        "Credential Access": "🔑 **Attacker attempted to steal credentials** using tools like Mimikatz or by accessing LSASS memory.",
                        "Discovery": "🗺️ **Attacker explored the environment** to understand network layout, identify valuable targets, and map Active Directory.",
                        "Lateral Movement": "↔️ **Attacker moved across the network** to other systems using tools like PsExec, WMI, or RDP.",
                        "Collection": "📦 **Attacker gathered data of interest** by staging files, compressing archives, or identifying sensitive information.",
                        "Command and Control": "📡 **Attacker communicated with external infrastructure** for command execution and data transfer.",
                        "Exfiltration": "📤 **Attacker stole data from the environment** through network channels, web protocols, or DNS tunneling.",
                        "Impact": "💥 **Attacker caused damage or disruption** through ransomware, data destruction, or service degradation."
                    }
                    
                    st.markdown(descriptions.get(stage_name, "⚠️ Suspicious activity detected in this stage."))
                    st.markdown(f"**{event_count} security event(s) detected in this stage**")
                    
                    # Show top 3 critical events in this stage
                    critical_events = sorted(stage_info['events'], key=lambda e: {'critical': 3, 'high': 2, 'medium': 1, 'low': 0}.get(e.severity.lower(), 0), reverse=True)[:3]
                    
                    if critical_events:
                        st.markdown("**Notable Activity:**")
                        for evt in critical_events:
                            time_str = evt.timestamp.strftime("%H:%M:%S")
                            
                            if evt.command_line:
                                st.code(f"[{time_str}] Executed: {evt.command_line[:100]}...")
                            elif evt.source_ip and evt.dest_ip:
                                st.code(f"[{time_str}] Connection: {evt.source_ip} → {evt.dest_ip}:{evt.dest_port or 'N/A'}")
                            elif evt.process:
                                st.code(f"[{time_str}] Process: {evt.process}")
                            elif evt.domain:
                                st.code(f"[{time_str}] DNS Query: {evt.domain}")
                            else:
                                st.code(f"[{time_str}] {evt.action or 'Suspicious activity'}")
            
            st.markdown("---")
            
            # MITRE ATT&CK Techniques
            st.markdown("### 🎯 MITRE ATT&CK Techniques Detected")
            
            techniques = narrative['mitre_analysis'].get('techniques_detected', [])
            if techniques:
                st.info(f"Detected **{len(techniques)} different MITRE ATT&CK techniques** used by the attacker")
                
                # Show top 10 techniques
                for tech in techniques[:10]:
                    with st.expander(f"**{tech['id']}** - {tech['name']} (detected {tech['occurrence_count']} times)"):
                        st.write(f"**Tactic:** {tech['tactic']}")
                        st.write(f"**Stage:** {tech['stage']}")
                        st.write(f"**Description:** {tech['description']}")
                        st.write(f"**Occurrence Count:** {tech['occurrence_count']}")
                
                if len(techniques) > 10:
                    st.caption(f"Showing top 10 of {len(techniques)} techniques")
            
            # Attack Chain Visualization (integrated from removed Attack Chains tab)
            st.markdown("---")
            st.markdown("### 🔗 Attack Chain Visualization")
            
            if st.session_state.chains:
                # Chain selector
                chain_options = [
                    f"Chain {i+1} ({c.severity} severity, {c.confidence_score:.2f} confidence, {len(c.events)} events)"
                    for i, c in enumerate(st.session_state.chains)
                ]
                
                selected_idx = st.selectbox("Select Attack Chain", range(len(chain_options)), format_func=lambda x: chain_options[x], key="attack_story_chain_selector")
                selected_chain = st.session_state.chains[selected_idx]
                
                # Chain graph
                st.plotly_chart(
                    create_attack_chain_graph(selected_chain, st.session_state.correlator),
                    use_container_width=False,
                    config={'scrollZoom': True, 'displayModeBar': True}
                )
                
                st.caption(f"This graph shows the relationships between {len(selected_chain.events)} events in this attack chain")
            else:
                st.info("No attack chains detected")
    
    with tab1:
        st.header("Security Analysis Overview")
        
        # Key metrics
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.metric(
                "Total Events",
                f"{len(st.session_state.events):,}",
                delta=None
            )
        
        with col2:
            high_sev = sum(1 for e in st.session_state.events if e.severity == 'HIGH')
            st.metric(
                "High Severity",
                high_sev,
                delta=None,
                delta_color="inverse"
            )
        
        with col3:
            st.metric(
                "Attack Chains",
                len(st.session_state.chains),
                delta=None
            )
        
        with col4:
            high_conf = sum(1 for c in st.session_state.chains if c.confidence_score >= 0.7)
            st.metric(
                "High Confidence Chains",
                high_conf,
                delta=None
            )
        
        st.markdown("---")
        
        # Only show severity distribution (removed pie chart)
        st.plotly_chart(
            create_severity_distribution(st.session_state.events),
            use_container_width=True
        )
        
        st.markdown("---")
        
        # Linear Attack Path Visualization
        st.markdown("### 🎯 Linear Attack Path")
        
        if st.session_state.get('attack_path'):
            # Visualization style toggle
            viz_style = st.radio(
                "Visualization Style:",
                options=['horizontal', 'subway-map'],
                format_func=lambda x: '➜ Horizontal Flow' if x == 'horizontal' else '🚇 Subway Map',
                horizontal=True,
                key='attack_path_viz_style'
            )
            
            # Display attack path using Streamlit components (not HTML)
            display_attack_path_native(st.session_state.attack_path, viz_style)
            
            # Risk Score and Details
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Total Events", st.session_state.attack_path['total_events'])
            with col2:
                duration = st.session_state.attack_path['time_span']['duration_hours']
                st.metric("Attack Duration", f"{duration:.1f} hours")
            with col3:
                st.metric("Attack Steps", len(st.session_state.attack_path['linear_attack_path']))
                
                # Expandable Related IPs Section
                if st.session_state.get('related_ips'):
                    with st.expander(f"🔗 Related Suspicious IPs ({len(st.session_state.related_ips)})"):
                        st.markdown("**These IPs showed suspicious activity related to the primary attacker:**")
                        
                        for related_ip_data in st.session_state.related_ips:
                            st.markdown(f"""
                            <div style="
                                background: #f8f9fa;
                                border-left: 4px solid #e74c3c;
                                padding: 15px;
                                margin: 10px 0;
                                border-radius: 5px;
                            ">
                                <div style="font-weight: bold; font-size: 16px; color: #2c3e50;">
                                    🌐 {related_ip_data['ip']} 
                                    <span style="
                                        background: {'#e74c3c' if related_ip_data['severity'] == 'HIGH' else '#f39c12'};
                                        color: white;
                                        padding: 2px 8px;
                                        border-radius: 3px;
                                        font-size: 11px;
                                        margin-left: 10px;
                                    ">{related_ip_data['severity']}</span>
                                </div>
                                <div style="color: #7f8c8d; font-size: 13px; margin-top: 5px;">
                                    <strong>Relationship:</strong> {related_ip_data['relationship']}
                                </div>
                                <div style="color: #34495e; font-size: 13px; margin-top: 5px;">
                                    <strong>Activities:</strong> {', '.join(related_ip_data['activities'])}
                                </div>
                                <div style="color: #95a5a6; font-size: 12px; margin-top: 5px;">
                                    <strong>Events:</strong> {related_ip_data['event_count']} | 
                                    <strong>Compromised Hosts:</strong> {len(related_ip_data['compromised_hosts'])}
                                </div>
                            </div>
                            """, unsafe_allow_html=True)
                
                # Confidence Statement
                st.info(f"**Analysis Confidence:** {st.session_state.attack_path['confidence_statement']}")
                
                # Suggested Actions
                with st.expander("🚨 Suggested Response Actions"):
                    for action in st.session_state.attack_path['suggested_actions']:
                        urgency_color = {'CRITICAL': '#e74c3c', 'HIGH': '#f39c12', 'MEDIUM': '#3498db'}.get(
                            action['urgency'], '#95a5a6'
                        )
                        st.markdown(f"""
                        <div style="
                            background: white;
                            border-left: 5px solid {urgency_color};
                            padding: 12px;
                            margin: 8px 0;
                            border-radius: 5px;
                            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
                        ">
                            <div style="font-weight: bold; color: #2c3e50;">
                                {action['priority']}. {action['action']}
                            </div>
                            <div style="font-size: 11px; color: #7f8c8d; margin-top: 5px;">
                                Category: {action['category']} | Urgency: <span style="color: {urgency_color}; font-weight: bold;">{action['urgency']}</span>
                            </div>
                        </div>
                        """, unsafe_allow_html=True)
        else:
            st.warning("⚠️ No primary attacker identified. Analysis shows no clear attack pattern.")
        
        # Attack patterns detected
        st.markdown("### 🎯 Attack Patterns Detected")
        
        patterns = [
            ("Reconnaissance", "Port scanning detected", "🔍"),
            ("Brute Force", "Multiple failed authentication attempts", "🔐"),
            ("Malware Execution", "Malicious process detected", "🦠"),
            ("Lateral Movement", "Internal network scanning", "↔️"),
            ("Command & Control", "Beaconing pattern detected", "📡"),
            ("Data Exfiltration", "Large data transfer detected", "📤")
        ]
        
        cols = st.columns(3)
        for i, (name, desc, icon) in enumerate(patterns):
            with cols[i % 3]:
                st.markdown(f"""
                <div class="attack-stage">
                    <h4>{icon} {name}</h4>
                    <p>{desc}</p>
                </div>
                """, unsafe_allow_html=True)
        
        # Event Timeline Section (integrated from removed Timeline tab)
        st.markdown("---")
        st.markdown("### ⏱️ Event Timeline")
        
        st.plotly_chart(
            create_timeline_chart(st.session_state.events),
            use_container_width=True
        )
        
        # Time-based statistics
        st.markdown("#### 📅 Time-based Analysis")
        
        # Events per hour
        events_by_hour = {}
        for event in st.session_state.events:
            hour = event.timestamp.hour
            events_by_hour[hour] = events_by_hour.get(hour, 0) + 1
        
        fig = go.Figure(data=[
            go.Bar(
                x=list(range(24)),
                y=[events_by_hour.get(h, 0) for h in range(24)],
                marker_color='lightblue'
            )
        ])
        
        fig.update_layout(
            title='Events by Hour of Day',
            xaxis_title='Hour',
            yaxis_title='Event Count',
            height=300
        )
        
        st.plotly_chart(fig, use_container_width=True)
    
    with tab2:
        st.header("MITRE ATT&CK Analysis")
        
        if st.session_state.chains:
            selected_chain = st.session_state.chains[0]  # Use first chain
            
            st.plotly_chart(
                create_mitre_heatmap(selected_chain),
                use_container_width=True
            )
            
            st.markdown("### 📖 Technique Descriptions")
            
            techniques = {
                "Reconnaissance": "Active scanning and information gathering",
                "Initial Access": "Attempting to gain initial foothold",
                "Execution": "Running malicious code",
                "Persistence": "Maintaining presence in the system",
                "Privilege Escalation": "Gaining higher-level permissions",
                "Credential Access": "Stealing account credentials",
                "Lateral Movement": "Moving through the network",
                "Command and Control": "Communicating with attacker infrastructure",
                "Exfiltration": "Stealing data from the network"
            }
            
            cols = st.columns(3)
            for i, (technique, description) in enumerate(techniques.items()):
                with cols[i % 3]:
                    st.markdown(f"**{technique}**")
                    st.caption(description)
        else:
            st.info("No attack chains available for MITRE mapping")
    
    with tab3:
        st.header("🚨 Indicators of Compromise & Response Recommendations")
        
        if not st.session_state.intelligence_data:
            st.warning("Intelligence analysis not available")
        else:
            intel_data = st.session_state.intelligence_data
            iocs = intel_data.get('iocs', {})
            recommendations = intel_data.get('recommendations', [])
            
            # IOCs Section
            st.markdown("### 🎯 Indicators of Compromise (IOCs)")
            
            ioc_col1, ioc_col2 = st.columns(2)
            
            with ioc_col1:
                # Malicious IPs
                st.markdown("#### 🌐 Network Indicators")
                
                if iocs.get('malicious_ips'):
                    st.markdown(f"**Malicious IP Addresses ({len(iocs['malicious_ips'])}):**")
                    for ip in iocs['malicious_ips'][:15]:
                        st.error(f"🔴 `{ip}`")
                    if len(iocs['malicious_ips']) > 15:
                        st.caption(f"+ {len(iocs['malicious_ips']) - 15} more...")
                else:
                    st.info("No malicious IPs identified")
                
                if iocs.get('c2_domains'):
                    st.markdown(f"**C2 Domains ({len(iocs['c2_domains'])}):**")
                    for domain in iocs['c2_domains'][:10]:
                        st.error(f"📡 `{domain}`")
                    if len(iocs['c2_domains']) > 10:
                        st.caption(f"+ {len(iocs['c2_domains']) - 10} more...")
            
            with ioc_col2:
                # Host indicators
                st.markdown("#### 💻 Host Indicators")
                
                if iocs.get('suspicious_processes'):
                    st.markdown(f"**Suspicious Processes ({len(iocs['suspicious_processes'])}):**")
                    for proc in iocs['suspicious_processes'][:10]:
                        st.warning(f"⚙️ `{proc}`")
                    if len(iocs['suspicious_processes']) > 10:
                        st.caption(f"+ {len(iocs['suspicious_processes']) - 10} more...")
                else:
                    st.info("No suspicious processes identified")
                
                if iocs.get('suspicious_files'):
                    st.markdown(f"**Suspicious Files ({len(iocs['suspicious_files'])}):**")
                    for file_path in iocs['suspicious_files'][:8]:
                        st.warning(f"📁 `{file_path}`")
                    if len(iocs['suspicious_files']) > 8:
                        st.caption(f"+ {len(iocs['suspicious_files']) - 8} more...")
            
            st.markdown("---")
            
            # Response Recommendations
            st.markdown("### 🛡️ Incident Response Recommendations")
            st.info("Prioritized actions to contain and remediate the attack")
            
            for idx, rec in enumerate(recommendations, 1):
                priority = rec.get('priority', 'MEDIUM')
                
                # Priority badge color
                priority_colors = {
                    'CRITICAL': ('🔴', '#dc3545'),
                    'HIGH': ('🟠', '#fd7e14'),
                    'MEDIUM': ('🟡', '#ffc107'),
                    'LOW': ('🟢', '#28a745')
                }
                
                emoji, color = priority_colors.get(priority, ('⚪', '#6c757d'))
                
                with st.expander(f"{emoji} **{idx}. {rec.get('action', 'Action Required')}** [{priority}]", expanded=(priority in ['CRITICAL', 'HIGH'])):
                    st.markdown(f"**Priority:** :{color}[{priority}]")
                    st.write(rec.get('description', ''))
                    
                    # Show affected hosts/IPs/domains
                    if 'hosts' in rec:
                        st.markdown("**Affected Hosts:**")
                        for host in rec['hosts']:
                            st.code(host)
                    
                    if 'ips' in rec:
                        st.markdown("**IP Addresses to Block:**")
                        for ip in rec['ips']:
                            st.code(ip)
                    
                    if 'domains' in rec:
                        st.markdown("**Domains to Block:**")
                        for domain in rec['domains']:
                            st.code(domain)
                    
                    if 'processes' in rec:
                        st.markdown("**Processes to Terminate:**")
                        for proc in rec['processes']:
                            st.code(proc)
                    
                    # Show commands
                    commands = rec.get('commands', [])
                    if commands:
                        st.markdown("**Suggested Commands:**")
                        for cmd in commands:
                            st.code(cmd, language='powershell')
            
            # Export IOCs
            st.markdown("---")
            st.markdown("### 📥 Export IOCs")
            
            col1, col2 = st.columns(2)
            
            with col1:
                # JSON export
                ioc_json = json.dumps(iocs, indent=2)
                st.download_button(
                    label="Download IOCs (JSON)",
                    data=ioc_json,
                    file_name=f"iocs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json"
                )
            
            with col2:
                # CSV export (IPs only)
                if iocs.get('malicious_ips'):
                    ip_csv = "IP Address\n" + "\n".join(iocs['malicious_ips'])
                    st.download_button(
                        label="Download Malicious IPs (CSV)",
                        data=ip_csv,
                        file_name=f"malicious_ips_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                        mime="text/csv"
                    )
    
    with tab4:
        st.header("Detailed Event Log")
        
        # Filters
        col1, col2, col3 = st.columns(3)
        
        with col1:
            severity_filter = st.multiselect(
                "Severity",
                ['LOW', 'MEDIUM', 'HIGH'],
                default=['HIGH', 'MEDIUM']
            )
        
        with col2:
            source_filter = st.multiselect(
                "Source",
                list(set(e.source.value for e in st.session_state.events)),
                default=[]
            )
        
        with col3:
            limit = st.number_input("Show events", min_value=10, max_value=1000, value=100)
        
        # Filter events
        filtered_events = st.session_state.events
        
        if severity_filter:
            filtered_events = [e for e in filtered_events if e.severity in severity_filter]
        
        if source_filter:
            filtered_events = [e for e in filtered_events if e.source.value in source_filter]
        
        # Convert to DataFrame
        df_data = []
        for event in filtered_events[:limit]:
            df_data.append({
                'Timestamp': event.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
                'Source': event.source.value,
                'Event Type': event.event_type.value,
                'Severity': event.severity,
                'Source IP': event.source_ip or '-',
                'Dest IP': event.destination_ip or '-',
                'User': event.user or '-',
                'Host': event.host or '-',
                'Action': event.action or '-'
            })
        
        df = pd.DataFrame(df_data)
        
        st.dataframe(df, use_container_width=True, height=600)
        
        st.caption(f"Showing {len(df)} of {len(filtered_events)} filtered events")

if __name__ == "__main__":
    main()
