"""
Attack Path Visualizer
Creates visual representations of attack chains with MITRE ATT&CK mapping
Generates interactive graphs, timelines, and reports
"""

import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import networkx as nx

# MITRE ATT&CK Tactics mapping
MITRE_TACTICS = {
    "reconnaissance": {
        "id": "TA0043",
        "name": "Reconnaissance",
        "description": "Gather information to plan future operations",
        "color": "#FF6B6B"
    },
    "initial_access": {
        "id": "TA0001",
        "name": "Initial Access",
        "description": "Trying to get into your network",
        "color": "#FF8E53"
    },
    "execution": {
        "id": "TA0002",
        "name": "Execution",
        "description": "Running malicious code",
        "color": "#FFA07A"
    },
    "persistence": {
        "id": "TA0003",
        "name": "Persistence",
        "description": "Maintain foothold",
        "color": "#FFD700"
    },
    "privilege_escalation": {
        "id": "TA0004",
        "name": "Privilege Escalation",
        "description": "Gain higher-level permissions",
        "color": "#98D8C8"
    },
    "credential_access": {
        "id": "TA0006",
        "name": "Credential Access",
        "description": "Steal account credentials",
        "color": "#6BCB77"
    },
    "lateral_movement": {
        "id": "TA0008",
        "name": "Lateral Movement",
        "description": "Move through environment",
        "color": "#4D96FF"
    },
    "command_control": {
        "id": "TA0011",
        "name": "Command and Control",
        "description": "Communicate with compromised systems",
        "color": "#9D84B7"
    },
    "exfiltration": {
        "id": "TA0010",
        "name": "Exfiltration",
        "description": "Steal data",
        "color": "#E74C3C"
    }
}

class AttackPathVisualizer:
    """Main visualization engine"""
    
    def __init__(self, chains_file: str = "../event_chains.json"):
        self.chains_file = Path(chains_file)
        self.chains = []
        self.mitre_mapping = {}
        self.output_dir = Path("../visualizations")
        self.output_dir.mkdir(exist_ok=True)
        
    def load_chains(self):
        """Load event chains from JSON"""
        print(f"\n📂 Loading event chains from: {self.chains_file}")
        
        with open(self.chains_file, 'r') as f:
            self.chains = json.load(f)
        
        print(f"✓ Loaded {len(self.chains)} event chains")
        return self.chains
    
    def map_to_mitre(self, chain: Dict) -> List[str]:
        """Map event chain to MITRE ATT&CK tactics"""
        tactics = []
        events = chain.get('events', [])
        
        # Analyze events to determine tactics
        has_port_scan = False
        has_brute_force = False
        has_malware = False
        has_credential_dump = False
        has_lateral_movement = False
        has_persistence = False
        has_c2 = False
        has_exfiltration = False
        
        for event in events:
            source = event.get('source', '')
            action = str(event.get('action', '')).lower()
            severity = event.get('severity', '')
            raw_data = event.get('raw_data', {})
            
            # Reconnaissance
            if action == 'deny' and source == 'firewall':
                has_port_scan = True
            
            # Initial Access (brute force)
            if 'failed' in action and 'logon' in action:
                has_brute_force = True
            
            # Execution (malware)
            if source == 'edr' and severity == 'HIGH':
                if 'payload' in str(raw_data) or 'trojan' in str(raw_data).lower():
                    has_malware = True
            
            # Credential Access
            if 'mimikatz' in str(raw_data).lower() or 'credential' in action:
                has_credential_dump = True
            
            # Lateral Movement
            if 'psexec' in str(raw_data).lower() or event.get('destination_port') in [445, 3389]:
                has_lateral_movement = True
            
            # Persistence
            if 'scheduled_task' in event.get('event_type', '') or 'schtasks' in str(raw_data):
                has_persistence = True
            
            # C2 Communication
            if source == 'dns' and action == 'nxdomain':
                has_c2 = True
            
            # Exfiltration
            if source == 'web_proxy':
                bytes_sent = raw_data.get('bytes_sent', 0)
                if isinstance(bytes_sent, (int, str)):
                    try:
                        if int(bytes_sent) > 10000000:
                            has_exfiltration = True
                    except:
                        pass
        
        # Build tactics list
        if has_port_scan:
            tactics.append("reconnaissance")
        if has_brute_force or has_malware:
            tactics.append("initial_access")
        if has_malware:
            tactics.append("execution")
        if has_credential_dump:
            tactics.append("privilege_escalation")
            tactics.append("credential_access")
        if has_lateral_movement:
            tactics.append("lateral_movement")
        if has_persistence:
            tactics.append("persistence")
        if has_c2:
            tactics.append("command_control")
        if has_exfiltration:
            tactics.append("exfiltration")
        
        return tactics
    
    def create_attack_timeline(self, chain: Dict) -> go.Figure:
        """Create an interactive timeline of the attack"""
        events = chain.get('events', [])
        
        # Prepare data
        timestamps = []
        event_types = []
        sources = []
        severities = []
        descriptions = []
        colors = []
        
        severity_colors = {
            'HIGH': '#E74C3C',
            'MEDIUM': '#F39C12',
            'LOW': '#3498DB'
        }
        
        for event in events:
            timestamps.append(event.get('timestamp'))
            event_types.append(event.get('event_type', 'unknown'))
            sources.append(event.get('source', 'unknown'))
            severities.append(event.get('severity', 'LOW'))
            
            # Create description
            desc = f"Source: {event.get('source')}<br>"
            desc += f"Type: {event.get('event_type')}<br>"
            desc += f"Severity: {event.get('severity')}<br>"
            if event.get('source_ip'):
                desc += f"Source IP: {event.get('source_ip')}<br>"
            if event.get('destination_ip'):
                desc += f"Dest IP: {event.get('destination_ip')}<br>"
            if event.get('user'):
                desc += f"User: {event.get('user')}<br>"
            if event.get('action'):
                desc += f"Action: {event.get('action')}"
            
            descriptions.append(desc)
            colors.append(severity_colors.get(event.get('severity', 'LOW'), '#95A5A6'))
        
        # Create scatter plot
        fig = go.Figure()
        
        fig.add_trace(go.Scatter(
            x=timestamps,
            y=event_types,
            mode='markers',
            marker=dict(
                size=10,
                color=colors,
                line=dict(width=1, color='white')
            ),
            text=descriptions,
            hovertemplate='%{text}<extra></extra>',
            name='Events'
        ))
        
        fig.update_layout(
            title=f"Attack Timeline - {chain.get('chain_id')}",
            xaxis_title="Time",
            yaxis_title="Event Type",
            hovermode='closest',
            height=600,
            template='plotly_white'
        )
        
        return fig
    
    def create_attack_flow_graph(self, chain: Dict) -> go.Figure:
        """Create a network graph showing attack flow"""
        events = chain.get('events', [])
        
        # Build graph
        G = nx.DiGraph()
        
        # Add nodes and edges based on IP relationships
        prev_node = None
        node_positions = {}
        
        for i, event in enumerate(events[:100]):  # Limit to first 100 for readability
            src_ip = event.get('source_ip') or f"unknown_src_{i}"
            dst_ip = event.get('destination_ip') or f"unknown_dst_{i}"
            
            # Skip if both are None
            if not event.get('source_ip') and not event.get('destination_ip'):
                continue
            
            # Add source node
            if src_ip and src_ip not in G:
                G.add_node(src_ip, 
                          event_type=event.get('event_type'),
                          severity=event.get('severity'),
                          source=event.get('source'))
            
            # Add destination node and edge
            if dst_ip and dst_ip not in G:
                G.add_node(dst_ip,
                          event_type=event.get('event_type'),
                          severity=event.get('severity'),
                          source=event.get('source'))
            
            if src_ip and dst_ip:
                G.add_edge(src_ip, dst_ip, 
                          timestamp=event.get('timestamp'),
                          event_type=event.get('event_type'))
        
        # Create layout
        pos = nx.spring_layout(G, k=2, iterations=50)
        
        # Extract coordinates
        edge_x = []
        edge_y = []
        for edge in G.edges():
            x0, y0 = pos[edge[0]]
            x1, y1 = pos[edge[1]]
            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])
        
        edge_trace = go.Scatter(
            x=edge_x, y=edge_y,
            line=dict(width=0.5, color='#888'),
            hoverinfo='none',
            mode='lines'
        )
        
        node_x = []
        node_y = []
        node_text = []
        node_color = []
        
        severity_colors = {'HIGH': '#E74C3C', 'MEDIUM': '#F39C12', 'LOW': '#3498DB'}
        
        for node in G.nodes():
            x, y = pos[node]
            node_x.append(x)
            node_y.append(y)
            node_text.append(f"IP: {node}<br>Connections: {G.degree(node)}")
            
            node_data = G.nodes[node]
            node_color.append(severity_colors.get(node_data.get('severity', 'LOW'), '#95A5A6'))
        
        node_trace = go.Scatter(
            x=node_x, y=node_y,
            mode='markers+text',
            hovertext=node_text,
            hoverinfo='text',
            marker=dict(
                size=15,
                color=node_color,
                line=dict(width=2, color='white')
            ),
            text=[str(node)[:15] for node in G.nodes()],
            textposition="top center"
        )
        
        fig = go.Figure(data=[edge_trace, node_trace])
        fig.update_layout(
            title="Attack Flow Network",
            showlegend=False,
            hovermode='closest',
            height=700,
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            template='plotly_white'
        )
        
        return fig
    
    def create_mitre_heatmap(self, chain: Dict) -> go.Figure:
        """Create MITRE ATT&CK tactics heatmap"""
        tactics = self.map_to_mitre(chain)
        
        # Prepare data
        tactic_names = []
        tactic_ids = []
        descriptions = []
        colors = []
        values = []
        
        for tactic in tactics:
            if tactic in MITRE_TACTICS:
                info = MITRE_TACTICS[tactic]
                tactic_names.append(info['name'])
                tactic_ids.append(info['id'])
                descriptions.append(info['description'])
                colors.append(info['color'])
                values.append(1)
        
        # Create bar chart
        fig = go.Figure()
        
        fig.add_trace(go.Bar(
            y=tactic_names,
            x=values,
            orientation='h',
            marker=dict(color=colors),
            text=[f"{tid}: {desc}" for tid, desc in zip(tactic_ids, descriptions)],
            hovertemplate='<b>%{y}</b><br>%{text}<extra></extra>',
            name='Tactics'
        ))
        
        fig.update_layout(
            title="MITRE ATT&CK Tactics Coverage",
            xaxis_title="Detected",
            yaxis_title="Tactic",
            height=max(400, len(tactics) * 50),
            template='plotly_white',
            showlegend=False
        )
        
        return fig
    
    def create_severity_distribution(self, chain: Dict) -> go.Figure:
        """Create severity distribution pie chart"""
        events = chain.get('events', [])
        
        severity_counts = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for event in events:
            severity = event.get('severity', 'LOW')
            severity_counts[severity] += 1
        
        colors = ['#E74C3C', '#F39C12', '#3498DB']
        
        fig = go.Figure(data=[go.Pie(
            labels=list(severity_counts.keys()),
            values=list(severity_counts.values()),
            marker=dict(colors=colors),
            hole=0.3
        )])
        
        fig.update_layout(
            title="Event Severity Distribution",
            height=400,
            template='plotly_white'
        )
        
        return fig
    
    def create_source_distribution(self, chain: Dict) -> go.Figure:
        """Create log source distribution chart"""
        events = chain.get('events', [])
        
        source_counts = {}
        for event in events:
            source = event.get('source', 'unknown')
            source_counts[source] = source_counts.get(source, 0) + 1
        
        fig = go.Figure(data=[go.Bar(
            x=list(source_counts.keys()),
            y=list(source_counts.values()),
            marker=dict(color='#3498DB')
        )])
        
        fig.update_layout(
            title="Events by Log Source",
            xaxis_title="Source",
            yaxis_title="Count",
            height=400,
            template='plotly_white'
        )
        
        return fig
    
    def create_dashboard(self, chain: Dict):
        """Create a comprehensive dashboard"""
        print(f"\n📊 Creating visualizations for chain: {chain.get('chain_id')}")
        
        # Create individual visualizations
        timeline_fig = self.create_attack_timeline(chain)
        flow_fig = self.create_attack_flow_graph(chain)
        mitre_fig = self.create_mitre_heatmap(chain)
        severity_fig = self.create_severity_distribution(chain)
        source_fig = self.create_source_distribution(chain)
        
        # Save individual figures
        chain_id = chain.get('chain_id', 'chain_0')
        
        timeline_fig.write_html(self.output_dir / f"{chain_id}_timeline.html")
        print(f"  ✓ Saved timeline: {chain_id}_timeline.html")
        
        flow_fig.write_html(self.output_dir / f"{chain_id}_flow.html")
        print(f"  ✓ Saved flow graph: {chain_id}_flow.html")
        
        mitre_fig.write_html(self.output_dir / f"{chain_id}_mitre.html")
        print(f"  ✓ Saved MITRE mapping: {chain_id}_mitre.html")
        
        severity_fig.write_html(self.output_dir / f"{chain_id}_severity.html")
        print(f"  ✓ Saved severity distribution: {chain_id}_severity.html")
        
        source_fig.write_html(self.output_dir / f"{chain_id}_sources.html")
        print(f"  ✓ Saved source distribution: {chain_id}_sources.html")
        
        # Create combined dashboard
        self._create_combined_dashboard(chain, timeline_fig, flow_fig, mitre_fig, 
                                       severity_fig, source_fig)
    
    def _create_combined_dashboard(self, chain: Dict, timeline_fig, flow_fig, 
                                   mitre_fig, severity_fig, source_fig):
        """Create a single HTML dashboard with all visualizations"""
        chain_id = chain.get('chain_id', 'chain_0')
        
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Attack Path Analysis - {chain_id}</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background-color: #2C3E50;
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }}
        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .stat-value {{
            font-size: 32px;
            font-weight: bold;
            color: #3498DB;
        }}
        .stat-label {{
            color: #7F8C8D;
            margin-top: 5px;
        }}
        .section {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .indicators {{
            background: #FFF3CD;
            border-left: 4px solid #F39C12;
            padding: 15px;
            margin: 20px 0;
        }}
        .indicator-item {{
            margin: 5px 0;
            padding: 5px;
        }}
        h2 {{
            color: #2C3E50;
            border-bottom: 2px solid #3498DB;
            padding-bottom: 10px;
        }}
        .visualization {{
            margin: 20px 0;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ Attack Path Analysis Dashboard</h1>
        <p>Chain ID: {chain_id} | Confidence: {chain.get('confidence_score', 0):.2%} | Severity: {chain.get('severity', 'UNKNOWN')}</p>
    </div>
    
    <div class="stats">
        <div class="stat-card">
            <div class="stat-value">{chain.get('event_count', 0)}</div>
            <div class="stat-label">Total Events</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{chain.get('duration_seconds', 0) / 3600:.1f}h</div>
            <div class="stat-label">Attack Duration</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{chain.get('severity', 'N/A')}</div>
            <div class="stat-label">Severity Level</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{chain.get('confidence_score', 0):.0%}</div>
            <div class="stat-label">Confidence Score</div>
        </div>
    </div>
    
    <div class="section">
        <h2>🎯 Key Indicators</h2>
        <div class="indicators">
            {''.join(f'<div class="indicator-item">• {ind}</div>' for ind in chain.get('indicators', []))}
        </div>
    </div>
    
    <div class="section">
        <h2>📈 Attack Timeline</h2>
        <div class="visualization">
            {timeline_fig.to_html(full_html=False, include_plotlyjs='cdn')}
        </div>
    </div>
    
    <div class="section">
        <h2>🕸️ Attack Flow Network</h2>
        <div class="visualization">
            {flow_fig.to_html(full_html=False, include_plotlyjs='cdn')}
        </div>
    </div>
    
    <div class="section">
        <h2>🎯 MITRE ATT&CK Mapping</h2>
        <div class="visualization">
            {mitre_fig.to_html(full_html=False, include_plotlyjs='cdn')}
        </div>
    </div>
    
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 20px;">
        <div class="section">
            <h2>📊 Severity Distribution</h2>
            <div class="visualization">
                {severity_fig.to_html(full_html=False, include_plotlyjs='cdn')}
            </div>
        </div>
        
        <div class="section">
            <h2>📁 Source Distribution</h2>
            <div class="visualization">
                {source_fig.to_html(full_html=False, include_plotlyjs='cdn')}
            </div>
        </div>
    </div>
    
    <div class="section">
        <h2>📋 Attack Summary</h2>
        <p><strong>Correlation Type:</strong> {chain.get('correlation_type', 'Unknown')}</p>
        <p><strong>Start Time:</strong> {chain.get('start_time', 'Unknown')}</p>
        <p><strong>End Time:</strong> {chain.get('end_time', 'Unknown')}</p>
    </div>
</body>
</html>
"""
        
        output_file = self.output_dir / f"{chain_id}_dashboard.html"
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"  ✓ Saved complete dashboard: {chain_id}_dashboard.html")
    
    def generate_all_visualizations(self):
        """Generate visualizations for all chains"""
        print("\n" + "="*60)
        print("🎨 ATTACK PATH VISUALIZATION")
        print("="*60)
        
        self.load_chains()
        
        for chain in self.chains:
            self.create_dashboard(chain)
        
        print(f"\n✅ All visualizations saved to: {self.output_dir.absolute()}")
        print(f"\n💡 Open the dashboard HTML files in your browser to view the analysis!")

def main():
    """Main entry point"""
    visualizer = AttackPathVisualizer()
    visualizer.generate_all_visualizations()

if __name__ == "__main__":
    main()
