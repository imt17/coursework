#!/usr/bin/env python3
"""
Notification Module
Sends desktop and email notifications for security alerts.
"""

import subprocess
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any, List
from datetime import datetime


class NotificationManager:
    """Manages desktop and email notifications."""
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize notification manager.
        
        Args:
            config: Notification configuration dictionary
        """
        self.config = config
        self.enabled = config.get("enabled", False)
        self.desktop_enabled = config.get("desktop", {}).get("enabled", False)
        self.email_enabled = config.get("email", {}).get("enabled", False)
        self.alert_levels = config.get("alert_on_risk_levels", ["HIGH", "MEDIUM"])
        self._errors: List[str] = []
    
    def should_notify(self, risk_level: str) -> bool:
        """
        Check if notification should be sent for this risk level.
        
        Args:
            risk_level: Risk level (HIGH, MEDIUM, LOW)
            
        Returns:
            True if notification should be sent
        """
        if not self.enabled:
            return False
        return risk_level in self.alert_levels
    
    def send_alert(self, alert: Dict[str, Any]) -> Dict[str, bool]:
        """
        Send alert through enabled notification channels.
        
        Args:
            alert: Alert data from detection engine
            
        Returns:
            Dictionary of channel results (channel_name: success)
        """
        risk_level = alert.get("risk_level", "UNKNOWN")
        
        if not self.should_notify(risk_level):
            return {}
        
        results = {}
        
        if self.desktop_enabled:
            results["desktop"] = self._send_desktop_notification(alert)
        
        if self.email_enabled:
            results["email"] = self._send_email(alert)
        
        return results
    
    def _send_desktop_notification(self, alert: Dict[str, Any]) -> bool:
        """
        Send Linux desktop notification using notify-send.
        
        Args:
            alert: Alert data
            
        Returns:
            True if successful
        """
        try:
            risk_level = alert.get("risk_level", "UNKNOWN")
            
            # Determine urgency
            urgency_map = {
                "HIGH": "critical",
                "MEDIUM": "normal",
                "LOW": "low"
            }
            urgency = urgency_map.get(risk_level, "normal")
            
            # Create notification title and body
            title = f"🔒 Security Alert: {risk_level} Risk"
            
            explanation = alert.get("explanation", "")
            first_line = explanation.split('\n')[0] if explanation else alert.get("event_type", "alert")
            body = first_line[:100]  # Limit body length
            
            # Try notify-send (Linux)
            result = subprocess.run(
                [
                    'notify-send',
                    '--urgency', urgency,
                    '--app-name', 'Security Monitor',
                    '--icon', 'dialog-warning',
                    title,
                    body
                ],
                capture_output=True,
                timeout=5
            )
            
            return result.returncode == 0
            
        except FileNotFoundError:
            self._errors.append("Desktop notification: notify-send not found (install libnotify-bin)")
            return False
        except Exception as e:
            self._errors.append(f"Desktop notification failed: {e}")
            return False
    
    def _send_email(self, alert: Dict[str, Any]) -> bool:
        """
        Send email notification.
        
        Args:
            alert: Alert data
            
        Returns:
            True if successful
        """
        try:
            email_config = self.config.get("email", {})
            
            smtp_server = email_config.get("smtp_server")
            smtp_port = email_config.get("smtp_port", 587)
            smtp_user = email_config.get("smtp_user")
            smtp_password = email_config.get("smtp_password")
            from_addr = email_config.get("from_address")
            to_addrs = email_config.get("to_addresses", [])
            use_tls = email_config.get("use_tls", True)
            
            if not all([smtp_server, smtp_user, smtp_password, from_addr, to_addrs]):
                self._errors.append("Email: Missing required configuration (smtp_server, smtp_user, smtp_password, from_address, to_addresses)")
                return False
            
            # Create message
            msg = MIMEMultipart()
            msg['From'] = from_addr
            msg['To'] = ', '.join(to_addrs)
            msg['Subject'] = self._format_email_subject(alert)
            
            body = self._format_email_body(alert)
            msg.attach(MIMEText(body, 'plain'))
            
            # Send email
            with smtplib.SMTP(smtp_server, smtp_port) as server:
                if use_tls:
                    server.starttls()
                server.login(smtp_user, smtp_password)
                server.send_message(msg)
            
            return True
            
        except Exception as e:
            self._errors.append(f"Email notification failed: {e}")
            return False
    
    def _format_email_subject(self, alert: Dict[str, Any]) -> str:
        """Format email subject line."""
        risk_level = alert.get("risk_level", "UNKNOWN")
        event_type = alert.get("event_type", "alert")
        return f"[{risk_level}] Security Alert - {event_type}"
    
    def _format_email_body(self, alert: Dict[str, Any]) -> str:
        """Format email body."""
        risk_level = alert.get("risk_level", "UNKNOWN")
        explanation = alert.get("explanation", "No details available")
        triggered_rules = alert.get("triggered_rules", [])
        details = alert.get("details", {})
        timestamp = datetime.utcnow().isoformat() + "Z"
        
        body = f"""Security Alert Detected
========================

Risk Level: {risk_level}
Timestamp: {timestamp}
Triggered Rules: {', '.join(triggered_rules)}

Details:
--------
"""
        
        for key, value in details.items():
            body += f"{key}: {value}\n"
        
        body += f"""

Explanation:
------------
{explanation}

---
This is an automated alert from the Host-Based Monitoring Agent.
"""
        
        return body
    
    def test_notifications(self) -> Dict[str, bool]:
        """
        Test all enabled notification channels.
        
        Returns:
            Dictionary of test results
        """
        if not self.enabled:
            return {"error": "Notifications not enabled"}
        
        test_alert = {
            "risk_level": "MEDIUM",
            "event_type": "test_notification",
            "triggered_rules": ["TEST"],
            "explanation": "This is a test notification from the monitoring agent.\nVerifying notification channels are working correctly.",
            "details": {
                "test": "true",
                "timestamp": datetime.utcnow().isoformat()
            }
        }
        
        return self.send_alert(test_alert)
    
    def get_errors(self) -> List[str]:
        """
        Get list of notification errors.
        
        Returns:
            List of error messages
        """
        return self._errors.copy()
