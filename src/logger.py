#!/usr/bin/env python3
"""
Structured Logging Module
Provides JSON-formatted logging with event IDs, timestamps, and structured metadata.
"""

import json
import os
import stat
import uuid
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime
from enum import Enum


class LogLevel(Enum):
    """Log level classification."""
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class EventLogger:
    """Structured JSON event logger."""
    
    def __init__(self, output_file: str, log_level: str = "INFO",
                 fail_on_write_error: bool = False,
                 require_absolute_path: bool = True,
                 secure_open: bool = True):
        """
        Initialize event logger.
        
        Args:
            output_file: Path to log file
            log_level: Minimum log level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            fail_on_write_error: Raise on write failures instead of stderr fallback
            require_absolute_path: Require absolute output path for safer operation
            secure_open: Use symlink-safe open and restrictive permissions
        """
        self.output_file = Path(output_file)
        self.log_level = LogLevel[log_level.upper()]
        self.hostname = os.uname().nodename
        self.fail_on_write_error = fail_on_write_error
        self.require_absolute_path = require_absolute_path
        self.secure_open = secure_open

        if self.require_absolute_path and not self.output_file.is_absolute():
            raise ValueError(f"Logging output_file must be absolute: {self.output_file}")

        self.output_file = self.output_file.resolve()
        
        # Create log file directory if it doesn't exist
        self.output_file.parent.mkdir(parents=True, exist_ok=True)

    def _validate_output_target(self) -> None:
        """Validate output target and reject symlink-based writes."""
        if self.output_file.exists():
            st = os.lstat(self.output_file)
            if stat.S_ISLNK(st.st_mode):
                raise RuntimeError(f"Refusing to write logs to symlink: {self.output_file}")

    def _secure_append_json_line(self, log_entry: Dict[str, Any]) -> None:
        """Append JSON line using secure open flags where supported."""
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if self.secure_open and hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        fd = os.open(self.output_file, flags, 0o600)
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            json.dump(log_entry, f)
            f.write('\n')
        try:
            os.chmod(self.output_file, 0o600)
        except OSError:
            # Best-effort hardening only
            pass
    
    def log_event(self, event_type: str, risk_level: Optional[str], 
                  message: str, metadata: Optional[Dict[str, Any]] = None) -> str:
        """
        Log a structured event.
        
        Args:
            event_type: Type of event (e.g., "alert", "scan_complete", "error")
            risk_level: Risk level (LOW, MEDIUM, HIGH) or None
            message: Human-readable message
            metadata: Additional event metadata
            
        Returns:
            Event ID
        """
        event_id = str(uuid.uuid4())
        timestamp = datetime.utcnow().isoformat() + "Z"
        
        log_entry = {
            "event_id": event_id,
            "timestamp": timestamp,
            "hostname": self.hostname,
            "event_type": event_type,
            "risk_level": risk_level,
            "message": message,
            "metadata": metadata or {}
        }
        
        self._write_log_entry(log_entry)
        return event_id
    
    def log_alert(self, alert: Dict[str, Any]) -> str:
        """
        Log a security alert.
        
        Args:
            alert: Alert data from detection engine
            
        Returns:
            Event ID
        """
        event_id = str(uuid.uuid4())
        timestamp = datetime.utcnow().isoformat() + "Z"
        
        log_entry = {
            "event_id": event_id,
            "timestamp": timestamp,
            "hostname": self.hostname,
            "event_type": alert.get("event_type", "alert"),
            "risk_level": alert.get("risk_level"),
            "explanation": alert.get("explanation"),
            "triggered_rules": alert.get("triggered_rules", []),
            "details": alert.get("details", {}),
            "raw_change": alert.get("change", {})
        }
        
        self._write_log_entry(log_entry)
        return event_id
    
    def log_scan_start(self) -> str:
        """
        Log scan start event.
        
        Returns:
            Event ID
        """
        return self.log_event(
            event_type="scan_start",
            risk_level=None,
            message="Security scan initiated"
        )
    
    def log_scan_complete(self, scan_stats: Dict[str, Any]) -> str:
        """
        Log scan completion event.
        
        Args:
            scan_stats: Scan statistics
            
        Returns:
            Event ID
        """
        return self.log_event(
            event_type="scan_complete",
            risk_level=None,
            message="Security scan completed",
            metadata=scan_stats
        )
    
    def log_baseline_created(self, baseline_info: Dict[str, Any]) -> str:
        """
        Log baseline creation event.
        
        Args:
            baseline_info: Baseline metadata
            
        Returns:
            Event ID
        """
        return self.log_event(
            event_type="baseline_created",
            risk_level=None,
            message="New baseline created",
            metadata=baseline_info
        )
    
    def log_error(self, error_type: str, error_message: str, 
                  context: Optional[Dict[str, Any]] = None) -> str:
        """
        Log an error event.
        
        Args:
            error_type: Type of error
            error_message: Error message
            context: Additional context
            
        Returns:
            Event ID
        """
        return self.log_event(
            event_type="error",
            risk_level=None,
            message=f"{error_type}: {error_message}",
            metadata=context or {}
        )
    
    def _write_log_entry(self, log_entry: Dict[str, Any]) -> None:
        """
        Write log entry to file.
        
        Args:
            log_entry: Log entry to write
        """
        try:
            self._validate_output_target()
            self._secure_append_json_line(log_entry)
        except Exception as e:
            if self.fail_on_write_error:
                raise RuntimeError(f"Failed to write log entry: {e}") from e
            # Fallback to stderr if logging fails
            print(f"ERROR: Failed to write log entry: {e}", file=__import__('sys').stderr)
    
    def read_logs(self, limit: Optional[int] = None, 
                  event_type: Optional[str] = None,
                  risk_level: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Read logs from file with optional filtering.
        
        Args:
            limit: Maximum number of log entries to return
            event_type: Filter by event type
            risk_level: Filter by risk level
            
        Returns:
            List of log entries
        """
        logs = []
        
        if not self.output_file.exists():
            return logs
        
        try:
            with open(self.output_file, 'r') as f:
                for line in f:
                    try:
                        log_entry = json.loads(line.strip())
                        
                        # Apply filters
                        if event_type and log_entry.get("event_type") != event_type:
                            continue
                        if risk_level and log_entry.get("risk_level") != risk_level:
                            continue
                        
                        logs.append(log_entry)
                        
                        # Check limit
                        if limit and len(logs) >= limit:
                            break
                            
                    except json.JSONDecodeError:
                        continue
                        
        except Exception as e:
            print(f"ERROR: Failed to read logs: {e}")
        
        return logs
    
    def export_logs(self, output_path: str, 
                   event_type: Optional[str] = None,
                   risk_level: Optional[str] = None) -> bool:
        """
        Export logs to a separate file.
        
        Args:
            output_path: Path to export file
            event_type: Filter by event type
            risk_level: Filter by risk level
            
        Returns:
            True if successful, False otherwise
        """
        try:
            logs = self.read_logs(event_type=event_type, risk_level=risk_level)
            
            with open(output_path, 'w') as f:
                json.dump(logs, f, indent=2)
            
            return True
        except Exception as e:
            print(f"ERROR: Failed to export logs: {e}")
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get log statistics.
        
        Returns:
            Dictionary containing log statistics
        """
        logs = self.read_logs()
        
        stats = {
            "total_events": len(logs),
            "by_event_type": {},
            "by_risk_level": {},
            "alert_count": 0,
            "error_count": 0
        }
        
        for log in logs:
            event_type = log.get("event_type", "unknown")
            risk_level = log.get("risk_level", "N/A")
            
            # Count by event type
            stats["by_event_type"][event_type] = stats["by_event_type"].get(event_type, 0) + 1
            
            # Count by risk level
            if risk_level:
                stats["by_risk_level"][risk_level] = stats["by_risk_level"].get(risk_level, 0) + 1
            
            # Count alerts and errors
            if "alert" in event_type:
                stats["alert_count"] += 1
            if event_type == "error":
                stats["error_count"] += 1
        
        return stats
    
    def clear_logs(self) -> bool:
        """
        Clear all logs (use with caution).
        
        Returns:
            True if successful, False otherwise
        """
        try:
            if self.output_file.exists():
                self.output_file.unlink()
            return True
        except Exception as e:
            print(f"ERROR: Failed to clear logs: {e}")
            return False
