#!/usr/bin/env python3
"""
Baseline Management Module
Handles creation, storage, loading, and integrity verification of system baselines.
"""

import json
import hashlib
import os
from pathlib import Path
from typing import Dict, Any, Optional
from datetime import datetime


class BaselineManager:
    """Manages baseline creation, storage, and verification."""
    
    def __init__(self, storage_path: str):
        """
        Initialize baseline manager.
        
        Args:
            storage_path: Path to store baseline JSON file
        """
        self.storage_path = Path(storage_path)
        self._baseline_data: Optional[Dict[str, Any]] = None
        
    def create_baseline(self, fim_data: Dict[str, Any], persistence_data: Dict[str, Any],
                       runtime_context: Optional[Dict[str, Any]] = None) -> bool:
        """
        Create a new baseline atomically.
        
        Args:
            fim_data: File integrity monitoring data
            persistence_data: Persistence mechanism data
            runtime_context: Runtime identity metadata used for consistency checks
            
        Returns:
            True if successful, False otherwise
        """
        try:
            baseline = {
                "version": "1.0",
                "created_at": datetime.utcnow().isoformat() + "Z",
                "hostname": os.uname().nodename,
                "file_integrity": fim_data,
                "persistence": persistence_data,
                "metadata": {
                    "file_count": len(fim_data.get("files", {})),
                    "persistence_count": len(persistence_data.get("entries", [])),
                    "runtime_context": runtime_context or {}
                }
            }
            
            # Calculate baseline integrity hash
            baseline_json = json.dumps(baseline, sort_keys=True, indent=2)
            integrity_hash = hashlib.sha256(baseline_json.encode()).hexdigest()
            baseline["integrity_hash"] = integrity_hash
            
            # Write atomically using temp file
            temp_path = self.storage_path.with_suffix('.tmp')
            with open(temp_path, 'w') as f:
                json.dump(baseline, f, indent=2)
            
            # Atomic rename
            temp_path.rename(self.storage_path)
            
            self._baseline_data = baseline
            return True
            
        except Exception as e:
            print(f"Error creating baseline: {e}")
            return False
    
    def load_baseline(self) -> Optional[Dict[str, Any]]:
        """
        Load baseline from storage.
        
        Returns:
            Baseline data if successful, None otherwise
        """
        try:
            if not self.storage_path.exists():
                return None
            
            with open(self.storage_path, 'r') as f:
                baseline = json.load(f)
            
            # Verify integrity
            if not self.verify_integrity(baseline):
                print("WARNING: Baseline integrity check failed!")
                return None
            
            self._baseline_data = baseline
            return baseline
            
        except Exception as e:
            print(f"Error loading baseline: {e}")
            return None
    
    def verify_integrity(self, baseline: Dict[str, Any]) -> bool:
        """
        Verify baseline has not been tampered with.
        
        Args:
            baseline: Baseline data to verify
            
        Returns:
            True if integrity is valid, False otherwise
        """
        try:
            stored_hash = baseline.get("integrity_hash")
            if not stored_hash:
                return False
            
            # Recalculate hash
            baseline_copy = baseline.copy()
            del baseline_copy["integrity_hash"]
            baseline_json = json.dumps(baseline_copy, sort_keys=True, indent=2)
            calculated_hash = hashlib.sha256(baseline_json.encode()).hexdigest()
            
            return stored_hash == calculated_hash
            
        except Exception as e:
            print(f"Error verifying baseline integrity: {e}")
            return False
    
    def get_baseline(self) -> Optional[Dict[str, Any]]:
        """
        Get current baseline data.
        
        Returns:
            Baseline data if loaded, None otherwise
        """
        if self._baseline_data is None:
            return self.load_baseline()
        return self._baseline_data
    
    def baseline_exists(self) -> bool:
        """
        Check if baseline file exists.
        
        Returns:
            True if baseline exists, False otherwise
        """
        return self.storage_path.exists()
    
    def get_baseline_info(self) -> Optional[Dict[str, Any]]:
        """
        Get baseline metadata without loading full baseline.
        
        Returns:
            Baseline info dict or None
        """
        baseline = self.get_baseline()
        if not baseline:
            return None
        
        return {
            "created_at": baseline.get("created_at"),
            "hostname": baseline.get("hostname"),
            "file_count": baseline.get("metadata", {}).get("file_count", 0),
            "persistence_count": baseline.get("metadata", {}).get("persistence_count", 0),
            "version": baseline.get("version"),
            "storage_path": str(self.storage_path)
        }
