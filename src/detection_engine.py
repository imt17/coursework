#!/usr/bin/env python3
"""
Detection Engine Module
Rule-based detection engine for classifying and explaining security events.
"""

from typing import Dict, Any, List, Optional
from enum import Enum
from pathlib import Path


class RiskLevel(Enum):
    """Risk level classification."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class DetectionEngine:
    """Rule-based detection engine for security event analysis."""
    
    # Suspicious directories
    USER_WRITABLE_DIRS = [
        "/tmp", "/var/tmp", "/dev/shm", 
        "/home", "/var/www", "/var/spool"
    ]
    
    TEMP_DIRS = ["/tmp", "/var/tmp", "/dev/shm"]
    
    CRITICAL_CONFIGS = [
        "/etc/passwd", "/etc/shadow", "/etc/sudoers",
        "/etc/ssh/sshd_config", "/etc/pam.d"
    ]
    
    ACCOUNT_FILES = [
        "/etc/passwd",   # User account information
        "/etc/shadow",   # Encrypted passwords
        "/etc/group",    # Group definitions
        "/etc/gshadow",  # Secure group information
        "/etc/sudoers"   # Sudo privileges
    ]
    
    AUTOSTART_DIRS = [
        "/.config/autostart/",     # User-specific autostart
        "/etc/xdg/autostart/",     # System-wide autostart
        "/.kde/Autostart/",        # KDE autostart
        "/.config/autostart-scripts/"  # Alternative autostart location
    ]
    
    def __init__(self, enabled_rules: Optional[List[str]] = None):
        """
        Initialize detection engine.
        
        Args:
            enabled_rules: List of enabled rule IDs (e.g., ["R1", "R2"])
        """
        self.enabled_rules = enabled_rules or ["R1", "R2", "R3", "R4", "R5", "R6"]
        self._rule_map = {
            "R1": self._rule_r1_persistence_user_writable,
            "R2": self._rule_r2_systemd_no_description,
            "R3": self._rule_r3_cron_temp_directory,
            "R4": self._rule_r4_critical_config_modified,
            "R5": self._rule_r5_account_manipulation,
            "R6": self._rule_r6_suspicious_autostart
        }
    
    def analyze_changes(self, fim_changes: List[Dict[str, Any]], 
                       persistence_changes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analyze detected changes and generate alerts.
        
        Args:
            fim_changes: List of file integrity changes
            persistence_changes: List of persistence mechanism changes
            
        Returns:
            List of alert events with risk classification and explanations
        """
        alerts = []
        
        # Analyze persistence changes
        for change in persistence_changes:
            alert = self._analyze_persistence_change(change)
            if alert:
                alerts.append(alert)
        
        # Analyze file integrity changes
        for change in fim_changes:
            alert = self._analyze_fim_change(change)
            if alert:
                alerts.append(alert)
        
        return alerts
    
    def _analyze_persistence_change(self, change: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Analyze a persistence mechanism change.
        
        Args:
            change: Persistence change event
            
        Returns:
            Alert event or None
        """
        entry = change.get("entry")
        if not entry:
            return None
        
        risk_level = RiskLevel.LOW
        triggered_rules = []
        explanations = []
        
        # Apply rules
        for rule_id in self.enabled_rules:
            if rule_id in self._rule_map:
                rule_result = self._rule_map[rule_id](change)
                if rule_result:
                    triggered_rules.append(rule_id)
                    explanations.append(rule_result["explanation"])
                    # Use highest risk level
                    if self._compare_risk_level(rule_result["risk"], risk_level) > 0:
                        risk_level = rule_result["risk"]
        
        # Only generate alert if rules triggered
        if not triggered_rules:
            return None
        
        return {
            "event_type": "persistence_alert",
            "risk_level": risk_level.value,
            "triggered_rules": triggered_rules,
            "explanation": self._build_explanation(change, explanations),
            "change": change,
            "details": {
                "persistence_type": entry.get("type"),
                "executable": entry.get("executable"),
                "command": entry.get("command") or entry.get("exec") or entry.get("exec_start"),
                "user": entry.get("user"),
                "trigger_type": entry.get("trigger_type")
            }
        }
    
    def _analyze_fim_change(self, change: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Analyze a file integrity change.
        
        Args:
            change: FIM change event
            
        Returns:
            Alert event or None
        """
        risk_level = RiskLevel.LOW
        triggered_rules = []
        explanations = []
        
        # Apply file-integrity rules (R4, R5)
        fim_rules = {
            "R4": self._rule_r4_critical_config_modified,
            "R5": self._rule_r5_account_manipulation,
        }

        for rule_id, rule_func in fim_rules.items():
            if rule_id not in self.enabled_rules:
                continue

            rule_result = rule_func(change)
            if not rule_result:
                continue

            triggered_rules.append(rule_id)
            explanations.append(rule_result["explanation"])

            # Keep the highest risk level when multiple rules trigger.
            if self._compare_risk_level(rule_result["risk"], risk_level) > 0:
                risk_level = rule_result["risk"]
        
        # Only generate alert if rules triggered
        if not triggered_rules:
            return None
        
        return {
            "event_type": "file_integrity_alert",
            "risk_level": risk_level.value,
            "triggered_rules": triggered_rules,
            "explanation": self._build_explanation(change, explanations),
            "change": change,
            "details": {
                "path": change.get("path"),
                "change_type": change.get("type"),
                "modifications": change.get("changes", [])
            }
        }
    
    def _rule_r1_persistence_user_writable(self, change: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        R1: Persistence entry executing from user-writable directory.
        Risk: HIGH
        
        Args:
            change: Change event
            
        Returns:
            Rule result or None
        """
        if change.get("type") not in ["persistence_created", "persistence_modified"]:
            return None
        
        entry = change.get("entry")
        if not entry:
            return None
        
        executable = entry.get("executable", "")
        if not executable:
            return None
        
        # Check if executable is in user-writable directory
        for suspicious_dir in self.USER_WRITABLE_DIRS:
            if executable.startswith(suspicious_dir + "/") or executable == suspicious_dir:
                return {
                    "risk": RiskLevel.HIGH,
                    "explanation": (
                        f"Persistence mechanism executing from user-writable directory ({suspicious_dir}). "
                        f"Executable: {executable}. This is a common malware persistence technique."
                    )
                }
        
        return None
    
    def _rule_r2_systemd_no_description(self, change: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        R2: systemd service without Description field.
        Risk: MEDIUM
        
        Args:
            change: Change event
            
        Returns:
            Rule result or None
        """
        if change.get("type") not in ["persistence_created", "persistence_modified"]:
            return None
        
        entry = change.get("entry")
        if not entry or entry.get("type") != "systemd_service":
            return None
        
        description = entry.get("description")
        if not description or description.strip() == "":
            service_name = entry.get("name", "unknown")
            return {
                "risk": RiskLevel.MEDIUM,
                "explanation": (
                    f"systemd service '{service_name}' lacks a Description field. "
                    f"Legitimate services typically include descriptive metadata. "
                    f"This may indicate an improperly configured or suspicious service."
                )
            }
        
        return None
    
    def _rule_r3_cron_temp_directory(self, change: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        R3: Cron job executing binary from /tmp, /var/tmp, or /dev/shm.
        Risk: HIGH
        
        Args:
            change: Change event
            
        Returns:
            Rule result or None
        """
        if change.get("type") not in ["persistence_created", "persistence_modified"]:
            return None
        
        entry = change.get("entry")
        if not entry or entry.get("type") != "cron":
            return None
        
        executable = entry.get("executable", "")
        command = entry.get("command", "")
        
        # Check executable path
        for temp_dir in self.TEMP_DIRS:
            if executable.startswith(temp_dir + "/") or temp_dir in command:
                return {
                    "risk": RiskLevel.HIGH,
                    "explanation": (
                        f"Cron job executing from temporary directory ({temp_dir}). "
                        f"Command: {command}. "
                        f"This is a strong indicator of malicious activity as temporary directories "
                        f"are commonly used for staging malware."
                    )
                }
        
        return None
    
    def _rule_r4_critical_config_modified(self, change: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        R4: Modification of critical config without package manager activity.
        Risk: MEDIUM
        
        Args:
            change: Change event
            
        Returns:
            Rule result or None
        """
        if change.get("type") not in ["file_modified", "file_created"]:
            return None
        
        file_path = change.get("path", "")
        
        # Check if this is a critical config file
        is_critical = False
        for critical_path in self.CRITICAL_CONFIGS:
            if file_path.startswith(critical_path):
                is_critical = True
                break
        
        if not is_critical:
            return None
        
        # Note: In a full implementation, we would check for package manager activity
        # For now, we flag all modifications to critical configs
        
        change_type = change.get("type")
        modifications = ", ".join(change.get("changes", ["unknown"]))
        
        return {
            "risk": RiskLevel.MEDIUM,
            "explanation": (
                f"Critical configuration file modified: {file_path}. "
                f"Change type: {change_type}. "
                f"Modifications: {modifications}. "
                f"Manual modifications to critical system files may indicate unauthorized access "
                f"or misconfiguration."
            )
        }
    
    def _rule_r5_account_manipulation(self, change: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        R5: Account manipulation detection.
        Risk: HIGH
        
        Detects modifications to user account files that may indicate:
        - Adding backdoor accounts
        - Privilege escalation via sudo
        - Password changes
        - Group membership modifications
        
        Args:
            change: Change event
            
        Returns:
            Rule result or None
        """
        if change.get("type") not in ["file_modified", "file_created"]:
            return None
        
        file_path = change.get("path", "")
        
        # Check if this is an account-related file
        is_account_file = False
        affected_file = None
        
        for account_file in self.ACCOUNT_FILES:
            if file_path == account_file or file_path.startswith(account_file + "/"):
                is_account_file = True
                affected_file = account_file
                break
        
        if not is_account_file:
            return None
        
        # Determine specific type of manipulation
        change_type = change.get("type")
        modifications = change.get("changes", [])
        
        explanation = f"Account manipulation detected in {affected_file}. "
        
        if change_type == "file_created":
            explanation += "New account file created (highly suspicious). "
        elif "content" in modifications:
            if "/etc/passwd" in file_path:
                explanation += "User account database modified - may indicate new account creation or modification. "
            elif "/etc/shadow" in file_path:
                explanation += "Password file modified - may indicate password changes or account compromise. "
            elif "/etc/group" in file_path or "/etc/gshadow" in file_path:
                explanation += "Group membership modified - may indicate privilege escalation attempt. "
            elif "/etc/sudoers" in file_path:
                explanation += "Sudo privileges modified - critical privilege escalation vector. "
            else:
                explanation += "Account-related file content changed. "
        
        if "permissions" in modifications:
            explanation += "File permissions changed (potential security weakening). "
        
        explanation += "Verify this change was authorized and investigate for unauthorized account activity."
        
        return {
            "risk": RiskLevel.HIGH,
            "explanation": explanation
        }
    
    def _rule_r6_suspicious_autostart(self, change: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        R6: Suspicious user login startup application.
        Risk: MEDIUM to HIGH
        
        Detects potentially malicious autostart entries that:
        - Execute from suspicious directories (temp, /tmp, etc.)
        - Have hidden or obfuscated names
        - Lack proper desktop entry metadata
        - Execute with suspicious commands
        
        Args:
            change: Change event
            
        Returns:
            Rule result or None
        """
        if change.get("type") not in ["persistence_created", "persistence_modified"]:
            return None
        
        entry = change.get("entry")
        if not entry or entry.get("type") != "autostart":
            return None
        
        executable = entry.get("executable", "")
        exec_cmd = entry.get("exec", "")
        name = entry.get("name", "")
        path = entry.get("path", "")
        
        risk_level = RiskLevel.MEDIUM
        red_flags = []
        
        # Check 1: Executable in temporary or user-writable directory
        for suspicious_dir in self.USER_WRITABLE_DIRS:
            if executable and (executable.startswith(suspicious_dir + "/") or suspicious_dir in exec_cmd):
                risk_level = RiskLevel.HIGH
                red_flags.append(f"Executes from suspicious directory ({suspicious_dir})")
                break
        
        # Check 2: Hidden or obfuscated names (starts with dot or random-looking)
        if name and (name.startswith('.') or len(name) < 3):
            red_flags.append(f"Suspicious name: '{name}'")
        
        # Check 3: Missing name field
        if not name or name.strip() == "":
            red_flags.append("Missing application name (unusual for legitimate software)")
        
        # Check 4: Suspicious commands (shell scripts, curl/wget downloads)
        suspicious_commands = ['curl', 'wget', 'bash -c', 'sh -c', 'python -c', 'perl -e', 'nc ', 'netcat']
        for suspicious_cmd in suspicious_commands:
            if suspicious_cmd in exec_cmd.lower():
                risk_level = RiskLevel.HIGH
                red_flags.append(f"Suspicious command pattern: '{suspicious_cmd}'")
                break
        
        # Check 5: Autostart path verification
        is_user_autostart = False
        for autostart_pattern in self.AUTOSTART_DIRS:
            if autostart_pattern in path:
                is_user_autostart = True
                break
        
        if not is_user_autostart:
            red_flags.append("Unusual autostart location")
        
        # Only trigger if we found red flags
        if not red_flags:
            return None
        
        explanation = f"Suspicious autostart entry detected. "
        explanation += f"Location: {path}. "
        if name:
            explanation += f"Application: {name}. "
        if executable:
            explanation += f"Executable: {executable}. "
        
        explanation += f"Red flags: {', '.join(red_flags)}. "
        explanation += "Autostart entries execute automatically when user logs in. "
        explanation += "Attackers commonly use this for persistence after system compromise."
        
        return {
            "risk": risk_level,
            "explanation": explanation
        }
    
    def _build_explanation(self, change: Dict[str, Any], rule_explanations: List[str]) -> str:
        """
        Build human-readable explanation for alert.
        
        Args:
            change: Change event
            rule_explanations: List of rule-specific explanations
            
        Returns:
            Combined explanation string
        """
        change_type = change.get("type", "unknown")
        
        # Build header based on change type
        if change_type == "persistence_created":
            header = "New persistence mechanism detected."
        elif change_type == "persistence_modified":
            header = "Existing persistence mechanism modified."
        elif change_type == "file_created":
            header = "New file detected in monitored location."
        elif change_type == "file_modified":
            header = "Monitored file modified."
        else:
            header = f"Change detected: {change_type}."
        
        # Combine with rule explanations
        full_explanation = f"{header}\n\n" + "\n\n".join(rule_explanations)
        
        return full_explanation
    
    def _compare_risk_level(self, level1: RiskLevel, level2: RiskLevel) -> int:
        """
        Compare two risk levels.
        
        Args:
            level1: First risk level
            level2: Second risk level
            
        Returns:
            Positive if level1 > level2, negative if level1 < level2, 0 if equal
        """
        risk_order = {RiskLevel.LOW: 1, RiskLevel.MEDIUM: 2, RiskLevel.HIGH: 3}
        return risk_order[level1] - risk_order[level2]
    
    def get_rule_descriptions(self) -> Dict[str, Dict[str, str]]:
        """
        Get descriptions of all available rules.
        
        Returns:
            Dictionary mapping rule IDs to descriptions
        """
        return {
            "R1": {
                "name": "Persistence in User-Writable Directory",
                "description": "Detects persistence mechanisms executing from user-writable directories",
                "risk": "HIGH"
            },
            "R2": {
                "name": "systemd Service Without Description",
                "description": "Detects systemd services lacking a Description field",
                "risk": "MEDIUM"
            },
            "R3": {
                "name": "Cron Job in Temporary Directory",
                "description": "Detects cron jobs executing binaries from temporary directories",
                "risk": "HIGH"
            },
            "R4": {
                "name": "Critical Configuration Modified",
                "description": "Detects modifications to critical system configuration files",
                "risk": "MEDIUM"
            },
            "R5": {
                "name": "Account Manipulation",
                "description": "Detects modifications to user account files (passwd, shadow, group, sudoers)",
                "risk": "HIGH"
            },
            "R6": {
                "name": "Suspicious User Login Startup",
                "description": "Detects suspicious autostart entries that execute on user login",
                "risk": "MEDIUM-HIGH"
            }
        }
