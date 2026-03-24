# System Architecture Diagram

```
┌──────────────────────────────────────────────────────────────────┐
│                         User Interface                            │
│                    python3 main.py [command]                      │
└────────────────────────────┬─────────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│                     MonitoringAgent (main.py)                     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐          │
│  │ init-baseline│  │     scan     │  │    status    │          │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘          │
│         │                  │                  │                   │
│         └──────────────────┴──────────────────┘                   │
└─────────────────────────────┬──────────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        │                     │                     │
        ▼                     ▼                     ▼
┌──────────────┐    ┌──────────────────┐    ┌─────────────┐
│   Baseline   │    │  FileIntegrity   │    │ Persistence │
│   Manager    │    │     Monitor      │    │   Monitor   │
│              │    │                  │    │             │
│ baseline.py  │    │     fim.py       │    │persistence.py│
└──────┬───────┘    └────────┬─────────┘    └──────┬──────┘
       │                     │                      │
       │ Create/Load         │ SHA-256              │ Scan
       │ Verify Integrity    │ Metadata             │ - Cron
       │                     │ Compare              │ - systemd
       │                     │                      │ - Autostart
       │                     │                      │
       └─────────────────────┼──────────────────────┘
                             │
                             ▼
                   ┌──────────────────┐
                   │ Detection Engine │
                   │                  │
                   │detection_engine.py│
                   │                  │
                   │ Rules: R1-R6     │
                   │ Risk: LOW/MED/HIGH│
                   │ Identity Guard   │
                   │ Explainability   │
                   └─────────┬────────┘
                             │
                             │ Alerts
                             ▼
                   ┌──────────────────┐
                   │  Event Logger    │
                   │                  │
                   │    logger.py     │
                   │                  │
                   │ JSON Format      │
                   │ ISO 8601         │
                   │ Secure File Open │
                   │ Symlink Check    │
                   │ Event IDs        │
                   └─────────┬────────┘
                             │
                             ▼
                   ┌──────────────────┐
                   │  monitoring.log  │
                   │  baseline.json   │
                   └──────────────────┘
```

## Data Flow: Baseline Creation

```
User Command
    │
    ├─> python3 main.py init-baseline
    │
    └─> MonitoringAgent.init_baseline()
          │
          ├─> FIM.create_baseline_snapshot()
          │     └─> Returns: {files: {...}, timestamp: ...}
          │
          ├─> PersistenceMonitor.create_baseline_snapshot()
          │     └─> Returns: {entries: [...], counts: {...}}
          │
          ├─> BaselineManager.create_baseline(fim_data, persistence_data, runtime_context)
          │     ├─> Calculate SHA-256 integrity hash
          │     ├─> Write to temp file
          │     └─> Atomic rename to baseline.json
          │
          └─> EventLogger.log_baseline_created(info)
                └─> Append to monitoring.log
```

## Data Flow: Security Scan

```
User Command
    │
    ├─> python3 main.py scan
    │
    └─> MonitoringAgent.scan()
          │
          ├─> BaselineManager.load_baseline()
          │     ├─> Read baseline.json
          │     ├─> Verify SHA-256 integrity
          │     └─> Returns: baseline_data
          │
          ├─> Runtime identity consistency check
          │     ├─> Compare uid/euid/username/home with baseline metadata
          │     ├─> If mismatch and policy=abort -> stop scan
          │     └─> If mismatch and policy=warn -> continue with warning
          │
          ├─> FIM.compare_with_baseline(baseline)
          │     ├─> Scan current file state
          │     ├─> Compare hashes & metadata
          │     └─> Returns: [change_events]
          │
          ├─> PersistenceMonitor.compare_with_baseline(baseline)
          │     ├─> Scan current persistence
          │     ├─> Compare against baseline
          │     └─> Returns: [change_events]
          │
          ├─> DetectionEngine.analyze_changes(fim_changes, persistence_changes)
          │     ├─> Apply Rule R1: User-writable dirs
          │     ├─> Apply Rule R2: systemd description
          │     ├─> Apply Rule R3: Cron in temp
          │     ├─> Apply Rule R4: Critical configs
          │     ├─> Apply Rule R5: Account manipulation
          │     ├─> Apply Rule R6: Suspicious autostart
          │     ├─> Classify risk level
          │     ├─> Generate explanation
          │     └─> Returns: [alerts]
          │
          ├─> For each alert:
          │     └─> EventLogger.log_alert(alert)
          │           └─> Append to monitoring.log
          │
          ├─> EventLogger.log_scan_complete(stats)
          │     └─> Append to monitoring.log
          │
          └─> Display summary to user
                ├─> Total changes
                ├─> Alert count by risk
                └─> Alert details
```

## Component Dependencies

```
main.py
  ├── baseline.py
  ├── fim.py
  ├── persistence.py
  ├── detection_engine.py
  └── logger.py

detection_engine.py
  └── (no dependencies)

logger.py
  └── (no dependencies)

fim.py
  └── (no dependencies)

persistence.py
  └── (no dependencies)

baseline.py
  └── (no dependencies)
```

**Note:** All modules are independent with no circular dependencies. Only `main.py` imports other modules, making the system highly modular and testable.

## File Formats

### Baseline Format (baseline.json)

```json
{
  "version": "1.0",
  "created_at": "2025-12-23T10:30:45.123456Z",
  "hostname": "linux-host",
  "file_integrity": {
    "files": {
      "/path/to/file": {
        "path": "/path/to/file",
        "hash": "sha256_hex_digest",
        "size": 12345,
        "permissions": "0o644",
        "owner_uid": 1000,
        "group_gid": 1000,
        "mtime": "2025-12-23T10:30:45",
        "mtime_timestamp": 1703332245.123
      }
    },
    "timestamp": "2025-12-23T10:30:45.123456Z",
    "monitored_paths": ["/etc/crontab", ...],
    "errors": []
  },
  "persistence": {
    "entries": [
      {
        "type": "cron",
        "source": "/etc/crontab",
        "line_number": 10,
        "schedule": "0 * * * *",
        "user": "root",
        "command": "/usr/bin/backup.sh",
        "executable": "/usr/bin/backup.sh",
        "trigger_type": "scheduled"
      }
    ],
    "timestamp": "2025-12-23T10:30:45.123456Z",
    "counts": {
      "cron_jobs": 12,
      "systemd_services": 87,
      "autostart_entries": 3,
      "total": 102
    },
    "errors": []
  },
  "metadata": {
    "file_count": 156,
    "persistence_count": 102,
    "runtime_context": {
      "uid": 1000,
      "euid": 1000,
      "username": "ubuntu",
      "home": "/home/ubuntu",
      "cwd": "/home/ubuntu/Documents/coursework-main",
      "python_executable": "/usr/bin/python3"
    }
  },
  "integrity_hash": "sha256_hash_of_entire_baseline"
}
```

### Log Format (monitoring.log)

Each line is a JSON object:

```json
{
  "event_id": "uuid4-string",
  "timestamp": "2025-12-23T10:30:45.123456Z",
  "hostname": "linux-host",
  "event_type": "persistence_alert",
  "risk_level": "HIGH",
  "explanation": "Cron job executing from temporary directory (/tmp)...",
  "triggered_rules": ["R3"],
  "details": {
    "persistence_type": "cron",
    "executable": "/tmp/malicious.sh",
    "command": "/tmp/malicious.sh --payload",
    "user": "root",
    "trigger_type": "scheduled"
  },
  "raw_change": {
    "type": "persistence_created",
    "entry": {...}
  }
}
```

### Configuration Format (config.json)

```json
{
  "monitoring": {
    "paths": [
      "/etc/crontab",
      "/etc/cron.d",
      "/etc/systemd/system",
      "/usr/lib/systemd/system",
      "/etc/passwd",
      "/etc/shadow",
      "/etc/sudoers",
      "/etc/ssh/sshd_config"
    ],
    "user_autostart": true,
    "scan_interval_seconds": 300
  },
  "detection": {
    "enabled_rules": ["R1", "R2", "R3", "R4", "R5", "R6"]
  },
  "logging": {
    "level": "INFO",
    "output_file": "monitoring.log",
    "format": "json",
    "fail_on_write_error": true,
    "require_absolute_path": true,
    "secure_open": true
  },
  "baseline": {
    "storage_path": "baseline.json"
  },
  "runtime": {
    "require_same_identity_as_baseline": true,
    "abort_on_identity_mismatch": true
  }
}
```

## Execution Flow Timeline

```
T0: User runs command
    └─> Parse CLI arguments

T1: Initialize components
    ├─> Load config.json
  ├─> Resolve baseline/log paths to absolute paths
    ├─> Create BaselineManager
    ├─> Create FileIntegrityMonitor
    ├─> Create PersistenceMonitor
    ├─> Create DetectionEngine
    └─> Create EventLogger

T2: Execute command logic
    ├─> init-baseline: Create baseline
    ├─> scan: Compare with baseline
    ├─> status: Show current state
    └─> export-logs: Export filtered logs

T3: Log operation
    └─> Write event to monitoring.log

T4: Display results
    └─> Print summary to stdout

T5: Exit
    └─> Return exit code (0=success, 1=error)
```

## State Machine

```
┌──────────────┐
│  No Baseline │
│   (Initial)  │
└──────┬───────┘
       │
       │ init-baseline
       │
       ▼
┌──────────────┐
│   Baseline   │
│   Created    │
└──────┬───────┘
       │
       │ scan
       │
       ▼
┌──────────────┐
│  Scanning    │
│  (Active)    │
└──────┬───────┘
       │
  │ runtime identity mismatch?
  │
  ├─ Yes + policy=abort ──> Stop Scan
  │
  ├─ Yes + policy=warn ──> Continue Scan
  │
  └─ No ────────────────> Continue Scan
  │
       │ changes detected?
       │
       ├─ Yes ──> Generate Alerts ──> Log Alerts
       │
       └─ No ──> Log Clean Scan
       
       │
       │ init-baseline (overwrites)
       │
       └──> Back to Baseline Created
```

## Module Interaction Matrix

|                  | baseline | fim | persistence | detection_engine | logger |
|------------------|----------|-----|-------------|------------------|--------|
| **main.py**      | ✓        | ✓   | ✓           | ✓                | ✓      |
| **baseline.py**  | -        |     |             |                  |        |
| **fim.py**       |          | -   |             |                  |        |
| **persistence.py**|         |     | -           |                  |        |
| **detection_engine.py**|    |     |             | -                |        |
| **logger.py**    |          |     |             |                  | -      |

✓ = imports/uses
- = self

**Clean architecture:** Only `main.py` imports other modules. All other modules are independent.
