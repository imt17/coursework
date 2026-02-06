#!/usr/bin/env python3
"""
Persistence Mechanism Monitoring Module
Detects and analyzes persistence mechanisms including cron jobs, systemd services, and autostart entries.
"""

import os
import re
import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime


class PersistenceMonitor:
    """Monitors various persistence mechanisms on Linux systems."""
    
    # Default directories to scan
    DEFAULT_SYSTEMD_DIRS = [
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
        "/usr/local/lib/systemd/system"
    ]
    
    DEFAULT_CRON_FILES = [
        "/etc/crontab"
    ]
    
    DEFAULT_CRON_DIRS = [
        "/etc/cron.d"
    ]
    
    def __init__(self, monitor_user_autostart: bool = True, 
                 additional_systemd_paths: Optional[List[str]] = None,
                 additional_cron_paths: Optional[List[str]] = None,
                 additional_autostart_paths: Optional[List[str]] = None,
                 scan_user_crontabs: bool = True):
        """
        Initialize persistence monitor.
        
        Args:
            monitor_user_autostart: Whether to monitor user autostart entries
            additional_systemd_paths: Additional systemd directories to scan
            additional_cron_paths: Additional cron directories to scan
            additional_autostart_paths: Additional autostart directories to scan
            scan_user_crontabs: Whether to scan user crontabs (via crontab -l)
        """
        self.monitor_user_autostart = monitor_user_autostart
        self.scan_user_crontabs = scan_user_crontabs
        
        # Merge default and additional paths
        self.systemd_dirs = self.DEFAULT_SYSTEMD_DIRS.copy()
        if additional_systemd_paths:
            self.systemd_dirs.extend(additional_systemd_paths)
        
        self.cron_files = self.DEFAULT_CRON_FILES.copy()
        self.cron_dirs = self.DEFAULT_CRON_DIRS.copy()
        if additional_cron_paths:
            for path in additional_cron_paths:
                if os.path.isdir(path):
                    self.cron_dirs.append(path)
                else:
                    self.cron_files.append(path)
        
        self.autostart_dirs = []
        if monitor_user_autostart:
            # Default user autostart
            home = Path.home()
            self.autostart_dirs.append(str(home / ".config" / "autostart"))
        if additional_autostart_paths:
            self.autostart_dirs.extend(additional_autostart_paths)
        
        self._errors: List[str] = []
    
    def scan_cron_jobs(self) -> List[Dict[str, Any]]:
        """
        Scan system and user cron jobs.
        
        Returns:
            List of detected cron job entries
        """
        cron_entries = []
        
        # Scan configured cron files
        for cron_file in self.cron_files:
            cron_entries.extend(self._parse_crontab_file(cron_file))
        
        # Scan configured cron directories
        for cron_dir in self.cron_dirs:
            cron_path = Path(cron_dir)
            if cron_path.exists():
                try:
                    for cron_file in cron_path.iterdir():
                        if cron_file.is_file():
                            cron_entries.extend(self._parse_crontab_file(str(cron_file)))
                except (PermissionError, OSError) as e:
                    self._errors.append(f"Cannot scan {cron_dir}: {e}")
        
        # Scan user crontabs if enabled
        if self.scan_user_crontabs:
            cron_entries.extend(self._scan_user_crontabs())
        
        return cron_entries
    
    def _parse_crontab_file(self, file_path: str) -> List[Dict[str, Any]]:
        """
        Parse a crontab file.
        
        Args:
            file_path: Path to crontab file
            
        Returns:
            List of cron entries found
        """
        entries = []
        
        try:
            with open(file_path, 'r') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    
                    # Skip comments and empty lines
                    if not line or line.startswith('#'):
                        continue
                    
                    # Try to parse cron entry
                    entry = self._parse_cron_line(line, file_path, line_num)
                    if entry:
                        entries.append(entry)
                        
        except (PermissionError, FileNotFoundError, OSError) as e:
            self._errors.append(f"Cannot read crontab {file_path}: {e}")
        
        return entries
    
    def _parse_cron_line(self, line: str, source_file: str, line_num: int) -> Optional[Dict[str, Any]]:
        """
        Parse a single cron line.
        
        Args:
            line: Cron line to parse
            source_file: Source file path
            line_num: Line number in file
            
        Returns:
            Parsed cron entry or None
        """
        # Basic cron line pattern: schedule + user (optional) + command
        # Format: minute hour day month weekday [user] command
        parts = line.split(None, 6)
        
        if len(parts) < 6:
            return None
        
        # Check if this looks like a cron entry (starts with time pattern or @special)
        if parts[0].startswith('@'):
            # Special time specification (@reboot, @daily, etc.)
            schedule = parts[0]
            command_start_idx = 1
        elif re.match(r'^[\d\*\-\,\/]+$', parts[0]):
            # Standard cron time format
            schedule = ' '.join(parts[:5])
            command_start_idx = 5
        else:
            return None
        
        # Determine if user is specified (in /etc/crontab and /etc/cron.d files)
        if source_file in ["/etc/crontab"] or "/etc/cron.d/" in source_file:
            if len(parts) > command_start_idx + 1:
                user = parts[command_start_idx]
                command = ' '.join(parts[command_start_idx + 1:])
            else:
                user = "root"
                command = ' '.join(parts[command_start_idx:])
        else:
            user = "unknown"
            command = ' '.join(parts[command_start_idx:])
        
        # Extract executable path
        executable = self._extract_executable(command)
        
        return {
            "type": "cron",
            "source": source_file,
            "line_number": line_num,
            "schedule": schedule,
            "user": user,
            "command": command,
            "executable": executable,
            "trigger_type": "scheduled",
            "raw_line": line
        }
    
    def _scan_user_crontabs(self) -> List[Dict[str, Any]]:
        """
        Scan user crontabs using crontab -l.
        
        Returns:
            List of user cron entries
        """
        entries = []
        
        try:
            # Try to list current user's crontab
            result = subprocess.run(
                ['crontab', '-l'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                current_user = os.getenv('USER', 'unknown')
                for line_num, line in enumerate(result.stdout.splitlines(), 1):
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    
                    entry = self._parse_cron_line(line, f"crontab:{current_user}", line_num)
                    if entry:
                        entry['user'] = current_user
                        entries.append(entry)
                        
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
            self._errors.append(f"Cannot list user crontabs: {e}")
        
        return entries
    
    def scan_systemd_services(self) -> List[Dict[str, Any]]:
        """
        Scan systemd service files.
        
        Returns:
            List of detected systemd services
        """
        services = []
        
        # Use configured systemd service directories
        for service_dir in self.systemd_dirs:
            service_path = Path(service_dir)
            if not service_path.exists():
                continue
            
            try:
                for service_file in service_path.rglob("*.service"):
                    service_data = self._parse_systemd_service(service_file)
                    if service_data:
                        services.append(service_data)
            except (PermissionError, OSError) as e:
                self._errors.append(f"Cannot scan {service_dir}: {e}")
        
        return services
    
    def _parse_systemd_service(self, service_file: Path) -> Optional[Dict[str, Any]]:
        """
        Parse a systemd service file.
        
        Args:
            service_file: Path to service file
            
        Returns:
            Parsed service data or None
        """
        try:
            with open(service_file, 'r') as f:
                content = f.read()
            
            # Extract key fields
            exec_start = self._extract_systemd_field(content, 'ExecStart')
            description = self._extract_systemd_field(content, 'Description')
            user = self._extract_systemd_field(content, 'User')
            wanted_by = self._extract_systemd_field(content, 'WantedBy')
            
            # Extract executable
            executable = self._extract_executable(exec_start) if exec_start else None
            
            # Get file modification time
            stat_info = service_file.stat()
            mtime = datetime.fromtimestamp(stat_info.st_mtime).isoformat()
            
            return {
                "type": "systemd_service",
                "name": service_file.name,
                "path": str(service_file.absolute()),
                "description": description,
                "exec_start": exec_start,
                "executable": executable,
                "user": user or "root",
                "wanted_by": wanted_by,
                "trigger_type": "boot" if wanted_by else "manual",
                "mtime": mtime,
                "mtime_timestamp": stat_info.st_mtime
            }
            
        except (PermissionError, FileNotFoundError, OSError) as e:
            self._errors.append(f"Cannot parse service {service_file}: {e}")
            return None
    
    def _extract_systemd_field(self, content: str, field_name: str) -> Optional[str]:
        """
        Extract a field from systemd unit file content.
        
        Args:
            content: Unit file content
            field_name: Field name to extract
            
        Returns:
            Field value or None
        """
        pattern = rf'^{field_name}=(.+)$'
        match = re.search(pattern, content, re.MULTILINE)
        return match.group(1).strip() if match else None
    
    def scan_autostart_entries(self) -> List[Dict[str, Any]]:
        """
        Scan user autostart entries.
        
        Returns:
            List of detected autostart entries
        """
        entries = []
        
        # Scan all configured autostart directories
        for autostart_dir_str in self.autostart_dirs:
            autostart_dir = Path(autostart_dir_str)
            
            if not autostart_dir.exists():
                continue
            
            try:
                for desktop_file in autostart_dir.glob("*.desktop"):
                    entry = self._parse_desktop_file(desktop_file)
                    if entry:
                        entries.append(entry)
            except (PermissionError, OSError) as e:
                self._errors.append(f"Cannot scan autostart directory {autostart_dir}: {e}")
        
        return entries
    
    def _parse_desktop_file(self, desktop_file: Path) -> Optional[Dict[str, Any]]:
        """
        Parse a .desktop file.
        
        Args:
            desktop_file: Path to .desktop file
            
        Returns:
            Parsed desktop entry or None
        """
        try:
            with open(desktop_file, 'r') as f:
                content = f.read()
            
            # Extract fields
            name = self._extract_desktop_field(content, 'Name')
            exec_cmd = self._extract_desktop_field(content, 'Exec')
            comment = self._extract_desktop_field(content, 'Comment')
            
            executable = self._extract_executable(exec_cmd) if exec_cmd else None
            
            # Get file modification time
            stat_info = desktop_file.stat()
            mtime = datetime.fromtimestamp(stat_info.st_mtime).isoformat()
            
            return {
                "type": "autostart",
                "name": desktop_file.name,
                "path": str(desktop_file.absolute()),
                "display_name": name,
                "comment": comment,
                "exec": exec_cmd,
                "executable": executable,
                "user": os.getenv('USER', 'unknown'),
                "trigger_type": "login",
                "mtime": mtime,
                "mtime_timestamp": stat_info.st_mtime
            }
            
        except (PermissionError, FileNotFoundError, OSError) as e:
            self._errors.append(f"Cannot parse desktop file {desktop_file}: {e}")
            return None
    
    def _extract_desktop_field(self, content: str, field_name: str) -> Optional[str]:
        """
        Extract a field from .desktop file content.
        
        Args:
            content: Desktop file content
            field_name: Field name to extract
            
        Returns:
            Field value or None
        """
        pattern = rf'^{field_name}=(.+)$'
        match = re.search(pattern, content, re.MULTILINE)
        return match.group(1).strip() if match else None
    
    def _extract_executable(self, command: str) -> Optional[str]:
        """
        Extract executable path from command string.
        
        Args:
            command: Command string
            
        Returns:
            Executable path or None
        """
        if not command:
            return None
        
        # Remove shell redirections and pipes
        command = re.split(r'[|>&<]', command)[0].strip()
        
        # Get first token (the executable)
        parts = command.split()
        if not parts:
            return None
        
        executable = parts[0]
        
        # Handle shell wrappers
        if executable in ['bash', 'sh', 'zsh', 'dash'] and len(parts) > 2:
            if parts[1] in ['-c', '-e']:
                # Extract command from shell -c
                return parts[2] if len(parts) > 2 else executable
        
        return executable
    
    def create_baseline_snapshot(self) -> Dict[str, Any]:
        """
        Create baseline snapshot of all persistence mechanisms.
        
        Returns:
            Dictionary containing baseline persistence data
        """
        self._errors.clear()
        
        cron_jobs = self.scan_cron_jobs()
        systemd_services = self.scan_systemd_services()
        autostart_entries = self.scan_autostart_entries()
        
        all_entries = cron_jobs + systemd_services + autostart_entries
        
        return {
            "entries": all_entries,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "counts": {
                "cron_jobs": len(cron_jobs),
                "systemd_services": len(systemd_services),
                "autostart_entries": len(autostart_entries),
                "total": len(all_entries)
            },
            "errors": self._errors.copy()
        }
    
    def compare_with_baseline(self, baseline: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Compare current state with baseline.
        
        Args:
            baseline: Baseline data to compare against
            
        Returns:
            List of change events detected
        """
        self._errors.clear()
        changes = []
        
        baseline_entries = baseline.get("persistence", {}).get("entries", [])
        current_snapshot = self.create_baseline_snapshot()
        current_entries = current_snapshot.get("entries", [])
        
        # Create lookup dictionaries based on unique identifiers
        baseline_dict = {self._get_entry_id(e): e for e in baseline_entries}
        current_dict = {self._get_entry_id(e): e for e in current_entries}
        
        baseline_ids = set(baseline_dict.keys())
        current_ids = set(current_dict.keys())
        
        # Detect new persistence entries
        new_ids = current_ids - baseline_ids
        for entry_id in new_ids:
            entry = current_dict[entry_id]
            changes.append({
                "type": "persistence_created",
                "persistence_type": entry.get("type"),
                "entry": entry,
                "baseline_entry": None,
                "timestamp": datetime.utcnow().isoformat() + "Z"
            })
        
        # Detect removed persistence entries
        removed_ids = baseline_ids - current_ids
        for entry_id in removed_ids:
            entry = baseline_dict[entry_id]
            changes.append({
                "type": "persistence_removed",
                "persistence_type": entry.get("type"),
                "entry": None,
                "baseline_entry": entry,
                "timestamp": datetime.utcnow().isoformat() + "Z"
            })
        
        # Detect modified persistence entries
        common_ids = baseline_ids & current_ids
        for entry_id in common_ids:
            baseline_entry = baseline_dict[entry_id]
            current_entry = current_dict[entry_id]
            
            if self._entries_differ(baseline_entry, current_entry):
                changes.append({
                    "type": "persistence_modified",
                    "persistence_type": current_entry.get("type"),
                    "entry": current_entry,
                    "baseline_entry": baseline_entry,
                    "timestamp": datetime.utcnow().isoformat() + "Z"
                })
        
        return changes
    
    def _get_entry_id(self, entry: Dict[str, Any]) -> str:
        """
        Generate unique identifier for persistence entry.
        
        Args:
            entry: Persistence entry
            
        Returns:
            Unique identifier string
        """
        entry_type = entry.get("type", "unknown")
        
        if entry_type == "cron":
            return f"cron:{entry.get('source')}:{entry.get('line_number')}"
        elif entry_type == "systemd_service":
            return f"systemd:{entry.get('path')}"
        elif entry_type == "autostart":
            return f"autostart:{entry.get('path')}"
        else:
            return f"unknown:{entry.get('path', 'unknown')}"
    
    def _entries_differ(self, baseline: Dict[str, Any], current: Dict[str, Any]) -> bool:
        """
        Check if two persistence entries differ.
        
        Args:
            baseline: Baseline entry
            current: Current entry
            
        Returns:
            True if entries differ, False otherwise
        """
        entry_type = baseline.get("type")
        
        if entry_type == "cron":
            return (baseline.get("command") != current.get("command") or
                    baseline.get("schedule") != current.get("schedule") or
                    baseline.get("user") != current.get("user"))
        elif entry_type == "systemd_service":
            return (baseline.get("exec_start") != current.get("exec_start") or
                    baseline.get("mtime_timestamp") != current.get("mtime_timestamp"))
        elif entry_type == "autostart":
            return (baseline.get("exec") != current.get("exec") or
                    baseline.get("mtime_timestamp") != current.get("mtime_timestamp"))
        
        return False
    
    def get_errors(self) -> List[str]:
        """
        Get list of errors encountered during last operation.
        
        Returns:
            List of error messages
        """
        return self._errors.copy()
