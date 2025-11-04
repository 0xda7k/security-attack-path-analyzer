"""
PDF Report Generator
Generates professional PDF reports from attack analysis
"""

from typing import List, Dict, Optional
from datetime import datetime
from io import BytesIO
import base64

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from reportlab.platypus import Image as RLImage
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

from log_parser import NormalizedEvent


class PDFReportGenerator:
    """Generates professional PDF security analysis reports"""
    
    def __init__(self):
        self.styles = None
        if REPORTLAB_AVAILABLE:
            self._initialize_styles()
    
    def _initialize_styles(self):
        """Initialize custom styles for PDF"""
        self.styles = getSampleStyleSheet()
        
        # Custom title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1f77b4'),
            spaceAfter=30,
            alignment=TA_CENTER
        ))
        
        # Section header
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=12,
            spaceBefore=12
        ))
        
        # Subsection
        self.styles.add(ParagraphStyle(
            name='SubSection',
            parent=self.styles['Heading3'],
            fontSize=13,
            textColor=colors.HexColor('#34495e'),
            spaceAfter=8
        ))
        
        # Critical alert
        self.styles.add(ParagraphStyle(
            name='CriticalAlert',
            parent=self.styles['Normal'],
            fontSize=12,
            textColor=colors.red,
            spaceAfter=6
        ))
    
    def generate_report(self, analysis_data: Dict, output_path: str = None) -> BytesIO:
        """Generate complete PDF report"""
        
        if not REPORTLAB_AVAILABLE:
            raise ImportError("reportlab library required. Install: pip install reportlab")
        
        # Create PDF buffer
        buffer = BytesIO()
        
        # Create document
        doc = SimpleDocTemplate(
            buffer if not output_path else output_path,
            pagesize=letter,
            rightMargin=72, leftMargin=72,
            topMargin=72, bottomMargin=18
        )
        
        # Build content
        story = []
        story.extend(self._build_cover_page(analysis_data))
        story.append(PageBreak())
        story.extend(self._build_executive_summary(analysis_data))
        story.append(PageBreak())
        story.extend(self._build_attack_timeline(analysis_data))
        story.append(PageBreak())
        story.extend(self._build_technical_details(analysis_data))
        story.append(PageBreak())
        story.extend(self._build_iocs(analysis_data))
        story.append(PageBreak())
        story.extend(self._build_recommendations(analysis_data))
        
        # Build PDF
        doc.build(story)
        
        if not output_path:
            buffer.seek(0)
            return buffer
        
        return None
    
    def _build_cover_page(self, data: Dict) -> List:
        """Build cover page"""
        story = []
        
        # Title
        story.append(Spacer(1, 2*inch))
        story.append(Paragraph("Security Incident Analysis Report", self.styles['CustomTitle']))
        story.append(Spacer(1, 0.5*inch))
        
        # Report info
        report_date = datetime.now().strftime("%B %d, %Y")
        info_data = [
            ["Report Generated:", report_date],
            ["Analysis Period:", data.get('analysis_period', 'N/A')],
            ["Total Events:", str(data.get('total_events', 0))],
            ["Severity Level:", data.get('severity_level', 'UNKNOWN')]
        ]
        
        info_table = Table(info_data, colWidths=[2*inch, 3*inch])
        info_table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 12),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
        ]))
        
        story.append(info_table)
        story.append(Spacer(1, 0.5*inch))
        
        # Warning if critical
        if data.get('severity_level') == 'CRITICAL':
            story.append(Paragraph(
                "⚠️ CRITICAL SECURITY INCIDENT DETECTED",
                self.styles['CriticalAlert']
            ))
        
        return story
    
    def _build_executive_summary(self, data: Dict) -> List:
        """Build executive summary section"""
        story = []
        
        story.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        story.append(Spacer(1, 12))
        
        # Impact overview
        impact = data.get('impact', {})
        summary_text = f"""
        A security incident was detected and analyzed across {data.get('total_events', 0)} security events.
        The attack compromised {impact.get('total_compromised', 0)} host(s) and employed 
        {data.get('mitre_techniques', 0)} different MITRE ATT&CK techniques.
        """
        story.append(Paragraph(summary_text, self.styles['Normal']))
        story.append(Spacer(1, 12))
        
        # Key metrics table
        metrics_data = [
            ["Metric", "Value"],
            ["Compromised Hosts", str(impact.get('total_compromised', 0))],
            ["Data Exfiltrated", f"{impact.get('data_exfiltrated_mb', 0)} MB"],
            ["Severity Score", f"{impact.get('severity_score', 0)}/100"],
            ["Critical Events", str(impact.get('critical_events', 0))],
            ["Attack Duration", data.get('duration', 'N/A')]
        ]
        
        metrics_table = Table(metrics_data, colWidths=[3*inch, 2*inch])
        metrics_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(metrics_table)
        story.append(Spacer(1, 12))
        
        # APT attribution
        apt_matches = data.get('apt_matches', [])
        if apt_matches:
            story.append(Paragraph("Threat Attribution", self.styles['SubSection']))
            story.append(Spacer(1, 6))
            
            for apt in apt_matches[:3]:
                apt_text = f"<b>{apt['group']}</b> - {apt['confidence']}% confidence match"
                story.append(Paragraph(apt_text, self.styles['Normal']))
                story.append(Spacer(1, 4))
        
        return story
    
    def _build_attack_timeline(self, data: Dict) -> List:
        """Build attack timeline section"""
        story = []
        
        story.append(Paragraph("Attack Timeline", self.styles['SectionHeader']))
        story.append(Spacer(1, 12))
        
        timeline = data.get('timeline', [])
        
        for idx, stage in enumerate(timeline, 1):
            # Stage header
            stage_name = stage.get('stage', 'Unknown')
            start_time = stage.get('start_time', 'N/A')
            event_count = len(stage.get('events', []))
            
            story.append(Paragraph(
                f"<b>Stage {idx}: {stage_name}</b> ({start_time})",
                self.styles['SubSection']
            ))
            story.append(Spacer(1, 6))
            
            # Stage description
            desc = self._get_stage_description(stage_name)
            story.append(Paragraph(desc, self.styles['Normal']))
            story.append(Spacer(1, 6))
            
            # Event count
            story.append(Paragraph(
                f"<i>{event_count} event(s) detected in this stage</i>",
                self.styles['Normal']
            ))
            story.append(Spacer(1, 12))
        
        return story
    
    def _build_technical_details(self, data: Dict) -> List:
        """Build technical details section"""
        story = []
        
        story.append(Paragraph("Technical Analysis", self.styles['SectionHeader']))
        story.append(Spacer(1, 12))
        
        # Patient zero
        patient_zero = data.get('patient_zero')
        if patient_zero:
            story.append(Paragraph("Patient Zero Identification", self.styles['SubSection']))
            story.append(Spacer(1, 6))
            
            pz_data = [
                ["Host:", patient_zero.get('host', 'Unknown')],
                ["Timestamp:", patient_zero.get('timestamp', 'Unknown')],
                ["Attack Vector:", patient_zero.get('attack_vector', 'Unknown')],
                ["Attacker IP:", patient_zero.get('attacker_ip', 'Unknown')]
            ]
            
            pz_table = Table(pz_data, colWidths=[2*inch, 4*inch])
            pz_table.setStyle(TableStyle([
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]))
            
            story.append(pz_table)
            story.append(Spacer(1, 12))
        
        # MITRE ATT&CK techniques
        techniques = data.get('mitre_techniques_list', [])
        if techniques:
            story.append(Paragraph("MITRE ATT&CK Techniques Detected", self.styles['SubSection']))
            story.append(Spacer(1, 6))
            
            tech_data = [["ID", "Technique Name", "Tactic", "Count"]]
            for tech in techniques[:10]:  # Top 10
                tech_data.append([
                    tech.get('id', ''),
                    tech.get('name', '')[:30],
                    tech.get('tactic', ''),
                    str(tech.get('occurrence_count', 0))
                ])
            
            tech_table = Table(tech_data, colWidths=[1*inch, 2.5*inch, 1.5*inch, 0.8*inch])
            tech_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            
            story.append(tech_table)
            story.append(Spacer(1, 12))
        
        # Attack types
        attack_types = data.get('attack_types', {})
        if attack_types:
            story.append(Paragraph("Attack Type Distribution", self.styles['SubSection']))
            story.append(Spacer(1, 6))
            
            for attack_type, count in attack_types.items():
                story.append(Paragraph(f"• <b>{attack_type}:</b> {count} occurrence(s)", self.styles['Normal']))
                story.append(Spacer(1, 4))
        
        return story
    
    def _build_iocs(self, data: Dict) -> List:
        """Build IOCs section"""
        story = []
        
        story.append(Paragraph("Indicators of Compromise (IOCs)", self.styles['SectionHeader']))
        story.append(Spacer(1, 12))
        
        iocs = data.get('iocs', {})
        
        # Malicious IPs
        if iocs.get('malicious_ips'):
            story.append(Paragraph("Malicious IP Addresses", self.styles['SubSection']))
            story.append(Spacer(1, 6))
            for ip in iocs['malicious_ips'][:15]:
                story.append(Paragraph(f"• {ip}", self.styles['Normal']))
                story.append(Spacer(1, 3))
            story.append(Spacer(1, 12))
        
        # C2 Domains
        if iocs.get('c2_domains'):
            story.append(Paragraph("Command & Control Domains", self.styles['SubSection']))
            story.append(Spacer(1, 6))
            for domain in iocs['c2_domains'][:15]:
                story.append(Paragraph(f"• {domain}", self.styles['Normal']))
                story.append(Spacer(1, 3))
            story.append(Spacer(1, 12))
        
        # Suspicious Processes
        if iocs.get('suspicious_processes'):
            story.append(Paragraph("Suspicious Processes", self.styles['SubSection']))
            story.append(Spacer(1, 6))
            for process in iocs['suspicious_processes'][:10]:
                story.append(Paragraph(f"• {process}", self.styles['Normal']))
                story.append(Spacer(1, 3))
            story.append(Spacer(1, 12))
        
        # Suspicious Files
        if iocs.get('suspicious_files'):
            story.append(Paragraph("Suspicious Files", self.styles['SubSection']))
            story.append(Spacer(1, 6))
            for file_path in iocs['suspicious_files'][:10]:
                story.append(Paragraph(f"• {file_path}", self.styles['Normal']))
                story.append(Spacer(1, 3))
        
        return story
    
    def _build_recommendations(self, data: Dict) -> List:
        """Build recommendations section"""
        story = []
        
        story.append(Paragraph("Incident Response Recommendations", self.styles['SectionHeader']))
        story.append(Spacer(1, 12))
        
        recommendations = data.get('recommendations', [])
        
        for idx, rec in enumerate(recommendations, 1):
            # Priority badge
            priority = rec.get('priority', 'MEDIUM')
            priority_color = {
                'CRITICAL': colors.red,
                'HIGH': colors.orange,
                'MEDIUM': colors.yellow,
                'LOW': colors.green
            }.get(priority, colors.grey)
            
            # Recommendation header
            story.append(Paragraph(
                f"<b>{idx}. {rec.get('action', 'Action Required')}</b> [{priority}]",
                self.styles['SubSection']
            ))
            story.append(Spacer(1, 6))
            
            # Description
            story.append(Paragraph(rec.get('description', ''), self.styles['Normal']))
            story.append(Spacer(1, 6))
            
            # Commands (if any)
            commands = rec.get('commands', [])
            if commands:
                story.append(Paragraph("<i>Suggested commands:</i>", self.styles['Normal']))
                for cmd in commands[:2]:
                    story.append(Paragraph(f"<font name='Courier'>{cmd}</font>", self.styles['Normal']))
                    story.append(Spacer(1, 3))
            
            story.append(Spacer(1, 12))
        
        # Footer
        story.append(Spacer(1, 0.5*inch))
        story.append(Paragraph(
            "--- End of Report ---",
            self.styles['Normal']
        ))
        
        return story
    
    def _get_stage_description(self, stage_name: str) -> str:
        """Get description for attack stage"""
        descriptions = {
            "Reconnaissance": "Attacker performed reconnaissance to identify targets and vulnerabilities.",
            "Initial Access": "Attacker gained initial foothold into the environment.",
            "Execution": "Malicious code was executed on compromised systems.",
            "Persistence": "Attacker established mechanisms to maintain access.",
            "Privilege Escalation": "Attacker elevated privileges to gain higher-level access.",
            "Defense Evasion": "Attacker attempted to avoid detection by security tools.",
            "Credential Access": "Attacker attempted to steal credentials and authentication material.",
            "Discovery": "Attacker explored the environment to understand the network.",
            "Lateral Movement": "Attacker moved across the network to other systems.",
            "Collection": "Attacker gathered data of interest for exfiltration.",
            "Command and Control": "Attacker communicated with external infrastructure.",
            "Exfiltration": "Attacker stole data from the environment.",
            "Impact": "Attacker caused damage or disruption to systems."
        }
        return descriptions.get(stage_name, "Suspicious activity detected.")
