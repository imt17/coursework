#!/usr/bin/env python3
"""
Host-Based Monitoring Agent - Main CLI Interface
Monitoring-only security agent for detecting unauthorized persistence and integrity changes.
"""

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, Any, Optional

from src.baseline import BaselineManager
from src.fim import FileIntegrityMonitor
from src.persistence import PersistenceMonitor
from src.detection_engine import DetectionEngine
from src.logger import EventLogger
from src.notifications import NotificationManager


class MonitoringAgent:
    """Main monitoring agent orchestrator."""
    
    def __init__(self, config_path: str = "config/config.json"):
        """
        Initialize monitoring agent.
        
        Args:
            config_path: Path to configuration file
        """
        self.config_path = Path(config_path).resolve()
        if self.config_path.parent.name == "config":
            self.project_root = self.config_path.parent.parent
        else:
            self.project_root = self.config_path.parent
        self.config = self._load_config(config_path)
        
        # Initialize components
        baseline_path = self._resolve_path(
            self.config.get("baseline", {}).get("storage_path", "baseline.json")
        )
        self.baseline_manager = BaselineManager(baseline_path)
        
        monitored_paths = self.config.get("monitoring", {}).get("paths", [])
        self.fim = FileIntegrityMonitor(monitored_paths)
        
        # Get persistence configuration
        monitor_autostart = self.config.get("monitoring", {}).get("user_autostart", True)
        persistence_config = self.config.get("monitoring", {}).get("persistence", {})
        
        additional_systemd = persistence_config.get("additional_systemd_paths", [])
        additional_cron = persistence_config.get("additional_cron_paths", [])
        additional_autostart = persistence_config.get("additional_autostart_paths", [])
        scan_user_crontabs = persistence_config.get("scan_user_crontabs", True)
        
        self.persistence = PersistenceMonitor(
            monitor_user_autostart=monitor_autostart,
            additional_systemd_paths=additional_systemd,
            additional_cron_paths=additional_cron,
            additional_autostart_paths=additional_autostart,
            scan_user_crontabs=scan_user_crontabs
        )
        
        enabled_rules = self.config.get("detection", {}).get("enabled_rules", ["R1", "R2", "R3", "R4"])
        self.detection_engine = DetectionEngine(enabled_rules)
        
        log_file = self._resolve_path(
            self.config.get("logging", {}).get("output_file", "monitoring.log")
        )
        log_level = self.config.get("logging", {}).get("level", "INFO")
        fail_on_write_error = self.config.get("logging", {}).get("fail_on_write_error", True)
        require_abs_log_path = self.config.get("logging", {}).get("require_absolute_path", True)
        secure_log_open = self.config.get("logging", {}).get("secure_open", True)

        self.logger = EventLogger(
            log_file,
            log_level,
            fail_on_write_error=fail_on_write_error,
            require_absolute_path=require_abs_log_path,
            secure_open=secure_log_open,
        )
        
        # Initialize notification manager
        notification_config = self.config.get("notifications", {"enabled": False})
        self.notification_manager = NotificationManager(notification_config)
    
    def _load_config(self, config_path: str) -> Dict[str, Any]:
        """
        Load configuration from file.
        
        Args:
            config_path: Path to config file
            
        Returns:
            Configuration dictionary
        """
        try:
            with open(config_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"ERROR: Failed to load config from {config_path}: {e}")
            print("Using default configuration...")
            return {
                "monitoring": {
                    "paths": ["/etc/crontab", "/etc/cron.d", "/etc/systemd/system"],
                    "user_autostart": True,
                    "scan_interval_seconds": 300
                },
                "detection": {
                    "enabled_rules": ["R1", "R2", "R3", "R4"]
                },
                "logging": {
                    "level": "INFO",
                    "output_file": "monitoring.log",
                    "format": "json",
                    "fail_on_write_error": True,
                    "require_absolute_path": True,
                    "secure_open": True
                },
                "baseline": {
                    "storage_path": "baseline.json"
                },
                "runtime": {
                    "require_same_identity_as_baseline": True,
                    "abort_on_identity_mismatch": True
                }
            }

    def _resolve_path(self, configured_path: str) -> str:
        """Resolve configured path against project root and return absolute string path."""
        path = Path(configured_path)
        if path.is_absolute():
            return str(path)
        return str((self.project_root / path).resolve())

    def _get_runtime_context(self) -> Dict[str, Any]:
        """Collect process identity context used for baseline consistency checks."""
        return {
            "uid": os.getuid(),
            "euid": os.geteuid(),
            "username": getpass.getuser(),
            "home": str(Path.home()),
            # Extra context is stored for incident triage but is not enforced for mismatch checks.
            "cwd": str(Path.cwd()),
            "python_executable": str(Path(sys.executable).resolve()),
        }

    def _check_runtime_consistency(self, baseline: Dict[str, Any]) -> Optional[str]:
        """Return mismatch reason if runtime identity differs from baseline context."""
        baseline_context = baseline.get("metadata", {}).get("runtime_context", {})
        if not baseline_context:
            return None

        current_context = self._get_runtime_context()
        check_keys = ["uid", "euid", "username", "home"]
        mismatches = []

        for key in check_keys:
            baseline_value = baseline_context.get(key)
            current_value = current_context.get(key)
            if baseline_value is None:
                continue
            if baseline_value != current_value:
                mismatches.append(f"{key}: baseline={baseline_value}, current={current_value}")

        if not mismatches:
            return None

        return "Runtime identity mismatch with baseline: " + "; ".join(mismatches)
    
    def init_baseline(self) -> bool:
        """
        Initialize system baseline.
        
        Returns:
            True if successful, False otherwise
        """
        print("Initializing baseline...")
        print("This will capture the current state of monitored files and persistence mechanisms.")
        
        # Collect FIM data
        print("\n[1/3] Scanning file integrity...")
        fim_data = self.fim.create_baseline_snapshot()
        file_count = len(fim_data.get("files", {}))
        print(f"  ✓ Captured {file_count} files")
        
        if self.fim.get_errors():
            print(f"  ⚠ Encountered {len(self.fim.get_errors())} errors:")
            for error in self.fim.get_errors()[:5]:  # Show first 5 errors
                print(f"    - {error}")
        
        # Collect persistence data
        print("\n[2/3] Scanning persistence mechanisms...")
        persistence_data = self.persistence.create_baseline_snapshot()
        counts = persistence_data.get("counts", {})
        print(f"  ✓ Found {counts.get('cron_jobs', 0)} cron jobs")
        print(f"  ✓ Found {counts.get('systemd_services', 0)} systemd services")
        print(f"  ✓ Found {counts.get('autostart_entries', 0)} autostart entries")
        
        if self.persistence.get_errors():
            print(f"  ⚠ Encountered {len(self.persistence.get_errors())} errors:")
            for error in self.persistence.get_errors()[:5]:
                print(f"    - {error}")
        
        # Create baseline
        print("\n[3/3] Creating baseline...")
        runtime_context = self._get_runtime_context()
        success = self.baseline_manager.create_baseline(
            fim_data,
            persistence_data,
            runtime_context=runtime_context,
        )
        
        if success:
            print(f"  ✓ Baseline created successfully")
            baseline_info = self.baseline_manager.get_baseline_info()
            if baseline_info:
                self.logger.log_baseline_created(baseline_info)
                print(f"\nBaseline stored at: {baseline_info['storage_path']}")
            else:
                self.logger.log_event(
                    "baseline_created",
                    None,
                    "New baseline created",
                    {"storage_path": str(self.baseline_manager.storage_path)},
                )
                print(f"\nBaseline stored at: {self.baseline_manager.storage_path}")
            return True
        else:
            print("  ✗ Failed to create baseline")
            self.logger.log_error("baseline_creation_failed", "Could not create baseline")
            return False
    
    def scan(self) -> bool:
        """
        Perform security scan against baseline.
        
        Returns:
            True if successful, False otherwise
        """
        # Check if baseline exists
        if not self.baseline_manager.baseline_exists():
            print("ERROR: No baseline found. Please run 'init-baseline' first.")
            return False
        
        # Load baseline
        baseline = self.baseline_manager.load_baseline()
        if not baseline:
            print("ERROR: Failed to load baseline or baseline integrity check failed.")
            return False

        runtime_policy = self.config.get("runtime", {})
        require_same_identity = runtime_policy.get("require_same_identity_as_baseline", True)
        abort_on_mismatch = runtime_policy.get("abort_on_identity_mismatch", True)
        mismatch_reason = self._check_runtime_consistency(baseline)

        if require_same_identity and mismatch_reason:
            print(f"ERROR: {mismatch_reason}")
            print("Hint: Run both 'init-baseline' and 'scan' with the same privilege mode.")
            if abort_on_mismatch:
                return False
            print("Continuing because abort_on_identity_mismatch=false")
        
        print("Starting security scan...")
        scan_start_time = time.time()
        self.logger.log_scan_start()
        
        # Scan for changes
        print("\n[1/3] Checking file integrity...")
        fim_changes = self.fim.compare_with_baseline(baseline)
        print(f"  ✓ Detected {len(fim_changes)} file changes")
        
        print("\n[2/3] Checking persistence mechanisms...")
        persistence_changes = self.persistence.compare_with_baseline(baseline)
        print(f"  ✓ Detected {len(persistence_changes)} persistence changes")
        
        # Analyze with detection engine
        print("\n[3/3] Analyzing changes...")
        alerts = self.detection_engine.analyze_changes(fim_changes, persistence_changes)
        print(f"  ✓ Generated {len(alerts)} alerts")
        
        # Log alerts
        alert_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
        for alert in alerts:
            self.logger.log_alert(alert)
            risk_level = alert.get("risk_level", "UNKNOWN")
            alert_counts[risk_level] = alert_counts.get(risk_level, 0) + 1
        
        # Calculate scan stats
        scan_duration = time.time() - scan_start_time
        scan_stats = {
            "duration_seconds": round(scan_duration, 2),
            "fim_changes": len(fim_changes),
            "persistence_changes": len(persistence_changes),
            "alerts_generated": len(alerts),
            "alerts_by_risk": alert_counts
        }
        
        self.logger.log_scan_complete(scan_stats)
        
        # Send notifications for alerts
        if self.notification_manager.enabled and alerts:
            print(f"\nSending notifications...")
            notification_success = {"desktop": 0, "email": 0}
            
            for alert in alerts:
                results = self.notification_manager.send_alert(alert)
                for channel, success in results.items():
                    if success:
                        notification_success[channel] += 1
            
            # Report notification results
            for channel, count in notification_success.items():
                if count > 0:
                    print(f"  ✓ {channel.capitalize()}: {count} notifications sent")
            
            # Show errors if any
            errors = self.notification_manager.get_errors()
            if errors:
                for error in errors:
                    print(f"  ✗ {error}")
        
        # Display summary
        print("\n" + "=" * 60)
        print("SCAN SUMMARY")
        print("=" * 60)
        print(f"Duration: {scan_stats['duration_seconds']}s")
        print(f"File changes: {scan_stats['fim_changes']}")
        print(f"Persistence changes: {scan_stats['persistence_changes']}")
        print(f"\nAlerts generated: {scan_stats['alerts_generated']}")
        
        if alerts:
            print(f"  HIGH:   {alert_counts.get('HIGH', 0)}")
            print(f"  MEDIUM: {alert_counts.get('MEDIUM', 0)}")
            print(f"  LOW:    {alert_counts.get('LOW', 0)}")
            
            print("\n" + "-" * 60)
            print("ALERTS")
            print("-" * 60)
            
            for i, alert in enumerate(alerts, 1):
                risk = alert.get("risk_level", "UNKNOWN")
                event_type = alert.get("event_type", "unknown")
                details = alert.get("details", {})
                
                print(f"\n[{i}] {risk} - {event_type}")
                
                if "path" in details:
                    print(f"    Path: {details['path']}")
                if "executable" in details:
                    print(f"    Executable: {details['executable']}")
                if "persistence_type" in details:
                    print(f"    Type: {details['persistence_type']}")
                
                print(f"    Rules: {', '.join(alert.get('triggered_rules', []))}")
                
                # Show first line of explanation
                explanation = alert.get("explanation", "")
                first_line = explanation.split('\n')[0] if explanation else ""
                print(f"    Summary: {first_line}")
        else:
            print("  No alerts generated - system appears clean")
        
        print("\n" + "=" * 60)
        
        return True
    
    def status(self) -> bool:
        """
        Show system status.
        
        Returns:
            True if successful, False otherwise
        """
        print("=" * 60)
        print("MONITORING AGENT STATUS")
        print("=" * 60)
        
        # Baseline info
        print("\nBaseline:")
        if self.baseline_manager.baseline_exists():
            baseline_info = self.baseline_manager.get_baseline_info()
            if baseline_info:
                print(f"  Status: ✓ Initialized")
                print(f"  Created: {baseline_info.get('created_at')}")
                print(f"  Hostname: {baseline_info.get('hostname')}")
                print(f"  Files monitored: {baseline_info.get('file_count')}")
                print(f"  Persistence entries: {baseline_info.get('persistence_count')}")
                print(f"  Storage: {baseline_info.get('storage_path')}")
            else:
                print(f"  Status: ✗ Corrupted or invalid")
        else:
            print(f"  Status: ✗ Not initialized")
        
        # Configuration
        print("\nConfiguration:")
        monitored_paths = self.config.get("monitoring", {}).get("paths", [])
        print(f"  Monitored paths: {len(monitored_paths)}")
        for path in monitored_paths[:5]:
            print(f"    - {path}")
        if len(monitored_paths) > 5:
            print(f"    ... and {len(monitored_paths) - 5} more")
        
        enabled_rules = self.config.get("detection", {}).get("enabled_rules", [])
        print(f"  Enabled rules: {', '.join(enabled_rules)}")

        runtime_policy = self.config.get("runtime", {})
        print("  Runtime identity check: " + (
            "Enabled" if runtime_policy.get("require_same_identity_as_baseline", True) else "Disabled"
        ))
        print("  Runtime mismatch policy: " + (
            "Abort" if runtime_policy.get("abort_on_identity_mismatch", True) else "Warn and continue"
        ))
        print(f"  Config path (resolved): {self.config_path}")
        print(f"  Baseline path (resolved): {self.baseline_manager.storage_path}")
        print(f"  Log path (resolved): {self.logger.output_file}")
        
        # Log statistics
        print("\nLog Statistics:")
        stats = self.logger.get_statistics()
        print(f"  Total events: {stats.get('total_events', 0)}")
        print(f"  Alerts: {stats.get('alert_count', 0)}")
        print(f"  Errors: {stats.get('error_count', 0)}")
        
        if stats.get('by_risk_level'):
            print(f"  By risk level:")
            for level, count in stats['by_risk_level'].items():
                if level and level != 'N/A':
                    print(f"    {level}: {count}")
        
        # Detection rules
        print("\nDetection Rules:")
        rules = self.detection_engine.get_rule_descriptions()
        for rule_id, rule_info in rules.items():
            enabled = "✓" if rule_id in enabled_rules else "✗"
            print(f"  {enabled} {rule_id}: {rule_info['name']} (Risk: {rule_info['risk']})")
        
        print("\n" + "=" * 60)
        
        return True
    
    def export_logs(self, output_path: str, event_type: Optional[str] = None,
                   risk_level: Optional[str] = None) -> bool:
        """
        Export logs to file.
        
        Args:
            output_path: Path to export file
            event_type: Optional event type filter
            risk_level: Optional risk level filter
            
        Returns:
            True if successful, False otherwise
        """
        print(f"Exporting logs to {output_path}...")
        
        filters = []
        if event_type:
            filters.append(f"event_type={event_type}")
        if risk_level:
            filters.append(f"risk_level={risk_level}")
        
        if filters:
            print(f"Filters: {', '.join(filters)}")
        
        success = self.logger.export_logs(output_path, event_type, risk_level)
        
        if success:
            # Count exported entries
            try:
                with open(output_path, 'r') as f:
                    data = json.load(f)
                    count = len(data)
                print(f"✓ Exported {count} log entries")
            except:
                print(f"✓ Logs exported successfully")
            return True
        else:
            print("✗ Failed to export logs")
            return False
    
    def test_notifications(self) -> bool:
        """
        Test notification channels.
        
        Returns:
            True if successful, False otherwise
        """
        print("Testing notification channels...\n")
        
        if not self.notification_manager.enabled:
            print("✗ Notifications are disabled")
            print("\nTo enable notifications:")
            print("  1. Edit config/config.json")
            print("  2. Set 'notifications.enabled' to true")
            print("  3. Enable 'desktop' and/or 'email' channels")
            print("  4. Configure email settings if using email")
            return False
        
        # Show configuration
        print("Configuration:")
        print(f"  Alert on risk levels: {', '.join(self.notification_manager.alert_levels)}")
        print(f"  Desktop notifications: {'Enabled' if self.notification_manager.desktop_enabled else 'Disabled'}")
        print(f"  Email notifications: {'Enabled' if self.notification_manager.email_enabled else 'Disabled'}")
        print()
        
        # Test notifications
        results = self.notification_manager.test_notifications()
        
        if not results or "error" in results:
            print("✗ No notification channels enabled")
            return False
        
        # Display results
        success_count = 0
        for channel, success in results.items():
            status = "✓" if success else "✗"
            print(f"{status} {channel.capitalize()}: {'Success' if success else 'Failed'}")
            if success:
                success_count += 1
        
        # Show errors
        errors = self.notification_manager.get_errors()
        if errors:
            print("\nErrors:")
            for error in errors:
                print(f"  • {error}")
        
        print(f"\n{success_count}/{len(results)} notification channels working")
        
        return success_count > 0


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Host-Based Monitoring Agent - Detects unauthorized persistence and integrity changes",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        '--config',
        default='config/config.json',
        help='Path to configuration file (default: config/config.json)'
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # init-baseline command
    subparsers.add_parser(
        'init-baseline',
        help='Initialize system baseline'
    )
    
    # scan command
    subparsers.add_parser(
        'scan',
        help='Perform security scan against baseline'
    )
    
    # status command
    subparsers.add_parser(
        'status',
        help='Show system status and statistics'
    )
    
    # export-logs command
    export_parser = subparsers.add_parser(
        'export-logs',
        help='Export logs to file'
    )
    export_parser.add_argument(
        '--output',
        required=True,
        help='Output file path'
    )
    export_parser.add_argument(
        '--event-type',
        help='Filter by event type'
    )
    export_parser.add_argument(
        '--risk-level',
        choices=['LOW', 'MEDIUM', 'HIGH'],
        help='Filter by risk level'
    )
    
    # test-notifications command
    subparsers.add_parser(
        'test-notifications',
        help='Test notification channels'
    )
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
    
    # Initialize agent
    try:
        agent = MonitoringAgent(args.config)
    except Exception as e:
        print(f"FATAL: Failed to initialize monitoring agent: {e}")
        return 1
    
    # Execute command
    try:
        if args.command == 'init-baseline':
            success = agent.init_baseline()
        elif args.command == 'scan':
            success = agent.scan()
        elif args.command == 'status':
            success = agent.status()
        elif args.command == 'export-logs':
            success = agent.export_logs(
                args.output,
                args.event_type,
                args.risk_level
            )
        elif args.command == 'test-notifications':
            success = agent.test_notifications()
        else:
            print(f"ERROR: Unknown command: {args.command}")
            return 1
        
        return 0 if success else 1
        
    except KeyboardInterrupt:
        print("\n\nOperation cancelled by user")
        return 130
    except Exception as e:
        print(f"\nFATAL ERROR: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
