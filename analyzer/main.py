#!/usr/bin/env python3
"""
Attack Path Analyzer - Complete CLI Tool
Comprehensive security log analysis and attack path detection system
"""

import argparse
import sys
from pathlib import Path
import webbrowser

from log_parser import UniversalLogParser
from event_correlator import EventCorrelator
from attack_visualizer import AttackPathVisualizer

def print_banner():
    """Print the application banner"""
    banner = """
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║           🛡️  ATTACK PATH ANALYZER  🛡️                       ║
║                                                               ║
║   Multi-Source Security Log Analysis & Visualization         ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"""
    print(banner)

def parse_args():
    parser = argparse.ArgumentParser(
        description="Analyze security logs and detect attack paths",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full analysis with all outputs
  python main.py --logs ../logs --full-analysis

  # Parse logs only
  python main.py --logs ../logs --parse-only
  
  # Correlate and visualize
  python main.py --logs ../logs --correlate --visualize
  
  # Open dashboard in browser
  python main.py --logs ../logs --full-analysis --open-browser
        """
    )
    
    parser.add_argument(
        "-l", "--logs",
        default="../logs",
        help="Directory containing log files (default: ../logs)"
    )
    
    parser.add_argument(
        "-o", "--output",
        default="../results",
        help="Output directory for results (default: ../results)"
    )
    
    parser.add_argument(
        "--parse-only",
        action="store_true",
        help="Only parse and normalize logs"
    )
    
    parser.add_argument(
        "--correlate",
        action="store_true",
        help="Run correlation analysis"
    )
    
    parser.add_argument(
        "--visualize",
        action="store_true",
        help="Generate visualizations"
    )
    
    parser.add_argument(
        "--full-analysis",
        action="store_true",
        help="Run complete analysis (parse + correlate + visualize)"
    )
    
    parser.add_argument(
        "--open-browser",
        action="store_true",
        help="Open dashboard in web browser after analysis"
    )
    
    parser.add_argument(
        "--severity",
        choices=['LOW', 'MEDIUM', 'HIGH', 'ALL'],
        default='ALL',
        help="Filter by severity level"
    )
    
    return parser.parse_args()

def run_full_analysis(log_dir: str, output_dir: str, open_browser: bool = False):
    """Run complete analysis pipeline"""
    print_banner()
    
    # Create output directory
    Path(output_dir).mkdir(exist_ok=True)
    
    try:
        # Step 1: Parse logs
        print("\n" + "="*60)
        print("STEP 1: LOG PARSING")
        print("="*60)
        parser = UniversalLogParser(log_directory=log_dir)
        events = parser.parse_all_logs()
        
        if not events:
            print("\n❌ No events found. Please check your log directory.")
            return False
        
        # Export normalized events
        normalized_output = Path(output_dir) / "normalized_events.json"
        parser.export_normalized_events(str(normalized_output))
        
        # Step 2: Correlate events
        print("\n" + "="*60)
        print("STEP 2: EVENT CORRELATION")
        print("="*60)
        correlator = EventCorrelator(events)
        chains = correlator.correlate_all()
        
        # Export chains
        chains_output = Path(output_dir) / "event_chains.json"
        correlator.export_chains(str(chains_output))
        
        # Step 3: Generate visualizations
        print("\n" + "="*60)
        print("STEP 3: VISUALIZATION GENERATION")
        print("="*60)
        
        visualizer = AttackPathVisualizer(chains_file=str(chains_output))
        visualizer.output_dir = Path(output_dir) / "visualizations"
        visualizer.generate_all_visualizations()
        
        # Print summary
        print("\n" + "="*60)
        print("📊 ANALYSIS COMPLETE!")
        print("="*60)
        print(f"\n✅ Results saved to: {Path(output_dir).absolute()}")
        print(f"\n📁 Generated Files:")
        print(f"  • normalized_events.json - All parsed events")
        print(f"  • event_chains.json - Correlated attack chains")
        print(f"  • visualizations/ - Interactive HTML dashboards")
        
        # Print statistics
        print(f"\n📈 Statistics:")
        print(f"  • Total Events: {len(events)}")
        print(f"  • Attack Chains: {len(chains)}")
        print(f"  • High Confidence Chains: {len(correlator.get_high_confidence_chains())}")
        print(f"  • Suspicious IPs: {correlator.stats['suspicious_ips_found']}")
        print(f"  • Compromised Hosts: {correlator.stats['compromised_hosts_found']}")
        
        # Show key findings
        if chains:
            print(f"\n🎯 Key Findings:")
            for chain in chains:
                print(f"\n  Chain: {chain.chain_id}")
                print(f"    Severity: {chain.severity}")
                print(f"    Confidence: {chain.confidence_score:.2%}")
                print(f"    Events: {len(chain.events)}")
                print(f"    Duration: {(chain.end_time - chain.start_time).total_seconds() / 3600:.1f} hours")
                print(f"    Indicators:")
                for indicator in chain.indicators[:5]:  # Show first 5
                    print(f"      • {indicator}")
        
        # Open browser if requested
        if open_browser:
            dashboard_path = Path(output_dir) / "visualizations" / "chain_0_dashboard.html"
            if dashboard_path.exists():
                print(f"\n🌐 Opening dashboard in browser...")
                webbrowser.open(f"file://{dashboard_path.absolute()}")
        
        print(f"\n💡 To view the dashboard, open:")
        print(f"   {Path(output_dir).absolute() / 'visualizations' / 'chain_0_dashboard.html'}")
        
        return True
        
    except Exception as e:
        print(f"\n❌ Error during analysis: {str(e)}")
        import traceback
        traceback.print_exc()
        return False

def run_parse_only(log_dir: str, output_dir: str):
    """Parse logs only"""
    print_banner()
    print("\n🔍 Parsing logs...")
    
    Path(output_dir).mkdir(exist_ok=True)
    
    parser = UniversalLogParser(log_directory=log_dir)
    events = parser.parse_all_logs()
    
    if events:
        output_file = Path(output_dir) / "normalized_events.json"
        parser.export_normalized_events(str(output_file))
        print(f"\n✅ Parsed {len(events)} events")
        print(f"📁 Saved to: {output_file.absolute()}")
        return True
    else:
        print("\n❌ No events found")
        return False

def run_correlate_only(log_dir: str, output_dir: str):
    """Run correlation analysis only"""
    print_banner()
    
    # First parse
    parser = UniversalLogParser(log_directory=log_dir)
    events = parser.parse_all_logs()
    
    if not events:
        print("\n❌ No events found")
        return False
    
    # Then correlate
    correlator = EventCorrelator(events)
    chains = correlator.correlate_all()
    
    # Export results
    Path(output_dir).mkdir(exist_ok=True)
    output_file = Path(output_dir) / "event_chains.json"
    correlator.export_chains(str(output_file))
    
    print(f"\n✅ Found {len(chains)} event chains")
    print(f"📁 Saved to: {output_file.absolute()}")
    return True

def main():
    """Main entry point"""
    args = parse_args()
    
    # Determine what to run
    if args.full_analysis:
        success = run_full_analysis(args.logs, args.output, args.open_browser)
    elif args.parse_only:
        success = run_parse_only(args.logs, args.output)
    elif args.correlate and args.visualize:
        # Run correlation then visualization
        success = run_correlate_only(args.logs, args.output)
        if success:
            chains_file = Path(args.output) / "event_chains.json"
            visualizer = AttackPathVisualizer(chains_file=str(chains_file))
            visualizer.output_dir = Path(args.output) / "visualizations"
            visualizer.generate_all_visualizations()
            if args.open_browser:
                dashboard_path = visualizer.output_dir / "chain_0_dashboard.html"
                if dashboard_path.exists():
                    webbrowser.open(f"file://{dashboard_path.absolute()}")
    elif args.correlate:
        success = run_correlate_only(args.logs, args.output)
    elif args.visualize:
        # Visualize existing chains
        print_banner()
        chains_file = Path(args.output) / "event_chains.json"
        if not chains_file.exists():
            print(f"\n❌ Chains file not found: {chains_file}")
            print("   Run with --correlate first")
            success = False
        else:
            visualizer = AttackPathVisualizer(chains_file=str(chains_file))
            visualizer.output_dir = Path(args.output) / "visualizations"
            visualizer.generate_all_visualizations()
            success = True
            if args.open_browser:
                dashboard_path = visualizer.output_dir / "chain_0_dashboard.html"
                if dashboard_path.exists():
                    webbrowser.open(f"file://{dashboard_path.absolute()}")
    else:
        # Default: full analysis
        success = run_full_analysis(args.logs, args.output, args.open_browser)
    
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
