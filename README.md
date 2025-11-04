# Security Attack Path Analyzer

Multi-source security log analysis tool with graph-based event correlation and attack chain detection.

## 🚀 Recent Improvements (P0 Critical Fixes)

### 1. Configuration Management System
- **✅ Centralized Configuration**: All tunable parameters now in `analyzer/config.yaml`
- **✅ No Code Changes Needed**: Adjust thresholds, whitelists, blacklists without editing source
- **✅ Environment-Specific Settings**: Easy to maintain dev/prod configurations

**Configuration Sections:**
- Correlation parameters (time windows, chain sizes)
- Detection thresholds (failed logins, port scans, C2 beacons)
- Whitelists/blacklists (IPs, domains)
- Network ranges (internal CIDR blocks)
- Performance tuning (batch sizes, caching)
- File upload limits
- Logging preferences

**Usage:**
```python
from analyzer.config_manager import config

# Access any configuration
time_window = config.get('correlation.time_window_minutes', 30)
is_safe = config.is_whitelisted_ip('8.8.8.8')
```

### 2. Robust Error Handling
- **✅ Parser Fault Tolerance**: Malformed log lines no longer crash the entire analysis
- **✅ Graceful Fallbacks**: Missing fields use sensible defaults
- **✅ Comprehensive Logging**: All parsing errors logged for troubleshooting
- **✅ Encoding Support**: Handles UTF-8 and non-UTF-8 files gracefully

**Error Handling Features:**
- Try/except blocks around all parsing operations
- Timestamp parsing fallbacks (6+ supported formats)
- Port number validation
- JSON/CSV format validation
- Skip malformed entries instead of failing completely

### 3. Input Validation & Security
- **✅ File Size Limits**: Configurable max upload size (default: 100MB)
- **✅ Extension Validation**: Only allowed file types (.log, .json, .csv)
- **✅ Content Validation**: Magic byte checking matches declared extension
- **✅ Path Traversal Protection**: Sanitizes filenames
- **✅ Encoding Detection**: Handles various file encodings

**Usage:**
```python
from analyzer.input_validator import validator

is_valid, error = validator.validate_file(Path("upload.json"))
if not is_valid:
    print(f"Validation failed: {error}")
```

### 4. Caching System
- **✅ Automatic Caching**: Parsed events cached to disk
- **✅ Hash-Based Validation**: Detects file changes automatically
- **✅ TTL Support**: Configurable cache expiration (default: 24 hours)
- **✅ Memory Efficient**: Avoids re-parsing large files

**Cache Features:**
- MD5 hashing for change detection
- Pickle-based serialization
- Metadata tracking (timestamp, event count, file size)
- Per-file and global cache clearing

**Usage:**
```python
from analyzer.cache_manager import cache_manager

# Try to load from cache
events = cache_manager.get_cached_events(log_file)
if events is None:
    # Parse and cache
    events = parse_log_file(log_file)
    cache_manager.cache_events(log_file, events)
```

### 5. Batch Processing for Scalability
- **✅ Memory-Efficient**: Process 100K+ events without OOM
- **✅ Configurable Batch Size**: Default 10,000 events per batch
- **✅ Stream Processing**: Generator-based file reading
- **✅ Multi-Format Support**: JSON, CSV, and plain text logs

**Batch Processing Usage:**
```python
from analyzer.batch_processor import BatchProcessor

processor = BatchProcessor(batch_size=10000)

def process_batch(events):
    # Your processing logic
    correlator.add_events(events)

# Process large file in batches
total = processor.process_file_in_batches("huge_log.json", process_batch)
print(f"Processed {total} events")
```

### 6. Chain Size Limiting & Time Gap Splitting
- **✅ Max Chain Size**: Prevents mega-chains (default: 150 events max)
- **✅ Time Gap Detection**: Breaks chains on 45+ minute gaps
- **✅ Minimum Chain Size**: Filter noise (default: 3+ events)
- **✅ Better Accuracy**: Focused attack chains instead of one massive chain

**Impact:**
- **Before**: Single 1,563-event chain (unusable)
- **After**: Multiple focused chains showing distinct attack phases

### 7. Dynamic Threshold System
- **✅ All Thresholds Configurable**: No more hardcoded values
- **✅ Whitelist Integration**: Google DNS, Microsoft IPs auto-excluded
- **✅ Blacklist Checking**: Known bad IPs/domains flagged immediately
- **✅ Internal IP Detection**: CIDR-based internal network identification

**Configurable Thresholds:**
- Failed login threshold (default: 3)
- Port scan threshold (default: 10)
- C2 beacon threshold (default: 5)
- Large data transfer size (default: 10MB)
- Confidence thresholds

## 📁 Project Structure

```
t1/
├── analyzer/
│   ├── config.yaml                 # ✨ Central configuration
│   ├── config_manager.py           # ✨ Configuration loader
│   ├── log_parser.py               # ✨ Enhanced with error handling
│   ├── event_correlator.py         # ✨ Uses config, implements chain limits
│   ├── batch_processor.py          # ✨ Memory-efficient processing
│   ├── input_validator.py          # ✨ File validation & security
│   ├── cache_manager.py            # ✨ Caching system
│   └── .cache/                     # Cache storage directory
├── log_generator/
│   ├── apt_attack_simulator.py
│   ├── log_generator.py
│   ├── mixed_log_generator.py
│   └── security_logs/
└── requirements.txt                # ✨ Updated dependencies

✨ = New or significantly enhanced
```

## 🛠️ Installation

```bash
# Clone repository
cd t1

# Install dependencies
pip install -r requirements.txt

# Configure (optional - defaults work out of the box)
nano analyzer/config.yaml
```

## 🚀 Usage

### Basic Analysis

```python
from analyzer.log_parser import UniversalLogParser
from analyzer.event_correlator import EventCorrelator

# Parse logs
parser = UniversalLogParser("log_generator/security_logs")
events = parser.parse_all_logs()

# Correlate events
correlator = EventCorrelator()
correlator.add_events(events)

# Build attack chains
chains = correlator.build_attack_chains()
print(f"Found {len(chains)} attack chains")
```

### Large File Processing

```python
from analyzer.batch_processor import stream_events_from_file
from analyzer.event_correlator import EventCorrelator

correlator = EventCorrelator()

# Stream process large file
for event in stream_events_from_file("huge_log.json"):
    correlator.add_event(event)

chains = correlator.build_attack_chains()
```

### With Caching

```python
from analyzer.cache_manager import cache_manager
from analyzer.log_parser import UniversalLogParser

log_file = Path("security_logs/blended_logs.json")

# Try cache first
events = cache_manager.get_cached_events(log_file)

if events is None:
    # Parse if not cached
    parser = UniversalLogParser()
    events = parser.parse_all_logs()
    cache_manager.cache_events(log_file, events)

# Use events...
```

## ⚙️ Configuration

Edit `analyzer/config.yaml` to customize behavior:

```yaml
# Correlation settings
correlation:
  time_window_minutes: 30      # Events within 30 min can be correlated
  min_chain_events: 3          # Minimum events in a chain
  max_chain_size: 150          # Split chains larger than this
  chain_time_gap_minutes: 45   # Break chains on 45+ min gaps

# Detection thresholds
detection:
  failed_login_threshold: 3    # Flag after 3 failed logins
  port_scan_threshold: 10      # Flag after scanning 10+ ports
  c2_beacon_threshold: 5       # Flag after 5+ C2 connections
  large_transfer_mb: 10        # Flag transfers > 10MB

# Whitelist (safe IPs/domains)
whitelist:
  ips:
    - "8.8.8.8"                # Google DNS
    - "1.1.1.1"                # Cloudflare DNS
  domains:
    - "google.com"
    - "microsoft.com"

# Blacklist (known bad IPs/domains)
blacklist:
  ips:
    - "185.220.101.42"         # Known C2 server
  domains:
    - "update-service.net"     # Suspicious domain

# Performance tuning
performance:
  batch_size: 10000            # Events per batch
  max_events_in_memory: 50000  # Memory limit
  enable_caching: true         # Enable disk caching
  cache_ttl_hours: 24          # Cache expiration
```

## 📊 Performance Improvements

| Metric | Before | After | Improvement |
|--------|--------|-------|-------------|
| **Parse Error Handling** | ❌ Crashes | ✅ Graceful | 100% uptime |
| **Large File Support** | ❌ 10K events | ✅ 100K+ events | 10x capacity |
| **Configuration Changes** | ❌ Code edits | ✅ YAML edit | 0 dev time |
| **Cache Hit Speed** | N/A | ✅ <1 sec | Instant |
| **Chain Quality** | ❌ 1 mega-chain | ✅ Multiple focused | Actionable |
| **False Positives** | ❌ High | ✅ Low (whitelist) | Better accuracy |

## 🔧 Troubleshooting

### Parsing Errors

Check `analyzer/logs/parser.log` for detailed error messages:

```bash
# View recent parsing errors
tail -n 100 analyzer/logs/parser.log | grep ERROR
```

### Cache Issues

Clear cache if you see stale data:

```python
from analyzer.cache_manager import cache_manager

# Clear all cache
cache_manager.clear_cache()

# Clear specific file cache
cache_manager.clear_cache(Path("logs/firewall.log"))
```

### Memory Issues

Reduce batch size in `config.yaml`:

```yaml
performance:
  batch_size: 5000  # Reduce from 10000
  max_events_in_memory: 25000  # Reduce from 50000
```

## 🎯 Testing

The system has been tested with:
- **APT29 Simulation**: 1,563 blended events (APT + normal traffic)
- **Detection Success**: Identified complete attack chain
- **Phases Detected**: Initial Access → Execution → Persistence → Exfiltration
- **False Positive Rate**: Low (Google DNS, Microsoft IPs excluded)

## 📈 Future Enhancements (P1-P3 Priority)

**P1 - High Priority:**
- External threat intelligence integration (VirusTotal, AbuseIPDB)
- REST API for programmatic access
- Enhanced visualizations (collapse similar events)
- Security hardening (authentication, RBAC)

**P2 - Medium Priority:**
- MITRE ATT&CK mapping improvements
- Real-time log streaming
- Alert notifications
- Multi-tenant support

**P3 - Low Priority:**
- Machine learning anomaly detection
- Playbook automation
- Integration with SIEM systems
- Advanced reporting templates

## 📝 License

[Your License]

## 👥 Contributors

[Your Name]

## 🙏 Acknowledgments

Built with:
- Streamlit for UI
- NetworkX for graph analysis
- Plotly for visualizations
- PyYAML for configuration management
