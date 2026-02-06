#!/usr/bin/env python3
"""
File Integrity Monitoring Module
Monitors files and directories for changes using SHA-256 hashing and metadata tracking.
"""

import hashlib
import os
import stat
from pathlib import Path
from typing import Dict, Any, List, Optional, Set
from datetime import datetime


class FileIntegrityMonitor:
    """Monitors file integrity using cryptographic hashing and metadata comparison."""
    
    def __init__(self, monitored_paths: List[str]):
        """
        Initialize FIM.
        
        Args:
            monitored_paths: List of files/directories to monitor
        """
        self.monitored_paths = [Path(p) for p in monitored_paths]
        self._errors: List[str] = []
    
    def calculate_file_hash(self, file_path: Path) -> Optional[str]:
        """
        Calculate SHA-256 hash of a file.
        
        Args:
            file_path: Path to file
            
        Returns:
            Hex digest of SHA-256 hash or None on error
        """
        try:
            sha256_hash = hashlib.sha256()
            with open(file_path, 'rb') as f:
                # Read in chunks to handle large files
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except (PermissionError, FileNotFoundError, OSError) as e:
            self._errors.append(f"Cannot hash {file_path}: {e}")
            return None
    
    def get_file_metadata(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """
        Extract file metadata.
        
        Args:
            file_path: Path to file
            
        Returns:
            Dictionary containing file metadata or None on error
        """
        try:
            file_stat = file_path.stat()
            
            return {
                "path": str(file_path.absolute()),
                "hash": self.calculate_file_hash(file_path),
                "size": file_stat.st_size,
                "permissions": oct(stat.S_IMODE(file_stat.st_mode)),
                "owner_uid": file_stat.st_uid,
                "group_gid": file_stat.st_gid,
                "mtime": datetime.fromtimestamp(file_stat.st_mtime).isoformat(),
                "mtime_timestamp": file_stat.st_mtime
            }
        except (PermissionError, FileNotFoundError, OSError) as e:
            self._errors.append(f"Cannot access {file_path}: {e}")
            return None
    
    def scan_directory(self, dir_path: Path, recursive: bool = True) -> List[Path]:
        """
        Scan directory for files.
        
        Args:
            dir_path: Directory to scan
            recursive: Whether to scan recursively
            
        Returns:
            List of file paths found
        """
        files = []
        try:
            if not dir_path.exists():
                self._errors.append(f"Directory does not exist: {dir_path}")
                return files
            
            if not dir_path.is_dir():
                # It's a file
                files.append(dir_path)
                return files
            
            if recursive:
                for item in dir_path.rglob('*'):
                    if item.is_file():
                        files.append(item)
            else:
                for item in dir_path.iterdir():
                    if item.is_file():
                        files.append(item)
                        
        except (PermissionError, OSError) as e:
            self._errors.append(f"Cannot scan directory {dir_path}: {e}")
        
        return files
    
    def create_baseline_snapshot(self) -> Dict[str, Any]:
        """
        Create baseline snapshot of all monitored paths.
        
        Returns:
            Dictionary containing baseline file data
        """
        self._errors.clear()
        files_data = {}
        all_files: Set[Path] = set()
        
        # Collect all files to monitor
        for path in self.monitored_paths:
            if not path.exists():
                self._errors.append(f"Monitored path does not exist: {path}")
                continue
            
            if path.is_file():
                all_files.add(path)
            elif path.is_dir():
                all_files.update(self.scan_directory(path, recursive=True))
        
        # Get metadata for each file
        for file_path in all_files:
            metadata = self.get_file_metadata(file_path)
            if metadata:
                files_data[str(file_path.absolute())] = metadata
        
        return {
            "files": files_data,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "monitored_paths": [str(p) for p in self.monitored_paths],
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
        
        baseline_files = baseline.get("file_integrity", {}).get("files", {})
        current_snapshot = self.create_baseline_snapshot()
        current_files = current_snapshot.get("files", {})
        
        baseline_paths = set(baseline_files.keys())
        current_paths = set(current_files.keys())
        
        # Detect new files
        new_files = current_paths - baseline_paths
        for file_path in new_files:
            changes.append({
                "type": "file_created",
                "path": file_path,
                "current_state": current_files[file_path],
                "baseline_state": None,
                "timestamp": datetime.utcnow().isoformat() + "Z"
            })
        
        # Detect deleted files
        deleted_files = baseline_paths - current_paths
        for file_path in deleted_files:
            changes.append({
                "type": "file_deleted",
                "path": file_path,
                "current_state": None,
                "baseline_state": baseline_files[file_path],
                "timestamp": datetime.utcnow().isoformat() + "Z"
            })
        
        # Detect modified files
        common_files = baseline_paths & current_paths
        for file_path in common_files:
            baseline_metadata = baseline_files[file_path]
            current_metadata = current_files[file_path]
            
            # Compare hash
            if baseline_metadata.get("hash") != current_metadata.get("hash"):
                changes.append({
                    "type": "file_modified",
                    "path": file_path,
                    "current_state": current_metadata,
                    "baseline_state": baseline_metadata,
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "changes": self._identify_changes(baseline_metadata, current_metadata)
                })
        
        return changes
    
    def _identify_changes(self, baseline: Dict[str, Any], current: Dict[str, Any]) -> List[str]:
        """
        Identify specific changes between baseline and current state.
        
        Args:
            baseline: Baseline metadata
            current: Current metadata
            
        Returns:
            List of change descriptions
        """
        changes = []
        
        if baseline.get("hash") != current.get("hash"):
            changes.append("content_modified")
        if baseline.get("size") != current.get("size"):
            changes.append("size_changed")
        if baseline.get("permissions") != current.get("permissions"):
            changes.append("permissions_changed")
        if baseline.get("owner_uid") != current.get("owner_uid"):
            changes.append("owner_changed")
        if baseline.get("group_gid") != current.get("group_gid"):
            changes.append("group_changed")
        
        return changes
    
    def get_errors(self) -> List[str]:
        """
        Get list of errors encountered during last operation.
        
        Returns:
            List of error messages
        """
        return self._errors.copy()
