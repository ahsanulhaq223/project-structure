import re
import json
from datetime import datetime, timedelta
from collections import defaultdict
from typing import List, Dict, Optional, Tuple
import hashlib
import random

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest

from config import config

class LogParser:
    """Parse multiple log formats"""
    
    @staticmethod
    def parse_firewall(log_line: str) -> Optional[Dict]:
        """Parse Cisco ASA, pfSense, and generic firewall logs"""
        # Cisco ASA pattern
        cisco_pattern = r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+%ASA-\d+-\d+:\s+(Deny|Permit)\s+(tcp|udp|icmp)\s+src\s+(\d+\.\d+\.\d+\.\d+)/(\d+)\s+dst\s+(\d+\.\d+\.\d+\.\d+)/(\d+)'
        match = re.search(cisco_pattern, log_line)
        
        if match:
            return {
                "timestamp": datetime.now(),  # Parse properly in production
                "source": "firewall_cisco",
                "severity": "WARN" if match.group(2) == "Deny" else "INFO",
                "source_ip": match.group(4),
                "source_port": int(match.group(5)),
                "destination_ip": match.group(6),
                "destination_port": int(match.group(7)),
                "protocol": match.group(3),
                "message": f"{match.group(2)} {match.group(3)} traffic",
                "raw_log": log_line[:1000]
            }
        
        # pfSense pattern
        pfsense_pattern = r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+(block|pass)\s+(\w+)\s+on\s+\S+\s+(\d+\.\d+\.\d+\.\d+):(\d+)\s+->\s+(\d+\.\d+\.\d+\.\d+):(\d+)'
        match = re.search(pfsense_pattern, log_line)
        
        if match:
            return {
                "timestamp": datetime.now(),
                "source": "firewall_pfsense",
                "severity": "WARN" if match.group(2) == "block" else "INFO",
                "source_ip": match.group(4),
                "source_port": int(match.group(5)),
                "destination_ip": match.group(6),
                "destination_port": int(match.group(7)),
                "protocol": match.group(3),
                "message": f"{match.group(2)} {match.group(3)} traffic",
                "raw_log": log_line[:1000]
            }
        
        return None
    
    @staticmethod
    def parse_web_server(log_line: str) -> Optional[Dict]:
        """Parse Apache/Nginx access logs"""
        # Common log format
        pattern = r'(\d+\.\d+\.\d+\.\d+)\s+-\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"'
        match = re.search(pattern, log_line)
        
        if match:
            request = match.group(4)
            status = int(match.group(5))
            
            return {
                "timestamp": datetime.now(),
                "source": "web_server",
                "severity": "ERROR" if status >= 400 else "INFO",
                "source_ip": match.group(1),
                "username": match.group(2) if match.group(2) != "-" else None,
                "message": request,
                "user_agent": match.group(8),
                "raw_log": log_line[:1000],
                "parsed_data": json.dumps({"status_code": status, "bytes": match.group(6)})
            }
        
        return None
    
    @staticmethod
    def parse_application_log(log_line: str) -> Dict:
        """Parse JSON or structured application logs"""
        # Try JSON first
        try:
            data = json.loads(log_line)
            return {
                "timestamp": datetime.fromisoformat(data.get("timestamp", datetime.now().isoformat())),
                "source": data.get("service", "application"),
                "severity": data.get("level", "INFO").upper(),
                "message": data.get("message", data.get("msg", "")),
                "transaction_id": data.get("transaction_id", data.get("trace_id")),
                "account_number": data.get("account_id"),
                "amount": data.get("amount"),
                "username": data.get("user"),
                "raw_log": log_line[:1000],
                "parsed_data": json.dumps(data)
            }
        except:
            pass
        
        # Fallback for plain text
        return {
            "timestamp": datetime.now(),
            "source": "application",
            "severity": "INFO",
            "message": log_line[:500],
            "raw_log": log_line[:1000]
        }
    
    @staticmethod
    def detect_pii(text: str) -> bool:
        """Check for PII in log messages"""
        for pattern_name, pattern in config.SENSITIVE_PATTERNS.items():
            if re.search(pattern, text):
                return True
        return False

class ThreatAnalyzer:
    """Advanced threat detection with ML"""
    
    def __init__(self):
        self.failed_logins = defaultdict(list)
        self.port_scan_tracker = defaultdict(set)
        self.request_tracker = defaultdict(list)
        self.isolation_forest = None
        self._train_anomaly_detector()
    
    def _train_anomaly_detector(self):
        """Train isolation forest for anomaly detection"""
        # Generate synthetic training data (in production, use real logs)
        np.random.seed(42)
        normal_data = np.random.normal(0, 1, (1000, 5))
        self.isolation_forest = IsolationForest(contamination=0.1, random_state=42)
        self.isolation_forest.fit(normal_data)
    
    def analyze(self, logs: List[Dict]) -> List[Dict]:
        """Comprehensive analysis of log batch"""
        alerts = []
        
        # Track metrics for correlation
        ip_activity = defaultdict(lambda: {"failed_logins": 0, "ports": set(), "requests": 0})
        
        for log in logs:
            ip = log.get("source_ip")
            if not ip:
                continue
            
            # Check failed logins
            if "fail" in log.get("message", "").lower() and "login" in log.get("message", "").lower():
                ip_activity[ip]["failed_logins"] += 1
                
                if ip_activity[ip]["failed_logins"] >= config.FAILED_LOGIN_THRESHOLD:
                    alert = self._create_alert(
                        severity="HIGH",
                        title=f"Brute Force Attack from {ip}",
                        description=f"{ip_activity[ip]['failed_logins']} failed logins",
                        mitre_tactic="Credential Access",
                        mitre_technique="T1110",
                        action="Block IP immediately",
                        source_ip=ip
                    )
                    alerts.append(alert)
            
            # Check for injection attempts
            message = log.get("message", "")
            injection_patterns = [
                (r"(?i)(select|insert|update|delete|drop).*?(from|into)", "SQL Injection"),
                (r"(?i)(<script|javascript:|onerror=)", "XSS"),
                (r"(?i)(\.\./|\.\.\\|%2e%2e%2f)", "Path Traversal"),
                (r"(?i)(;|\||`|\$\().*?(ls|cat|id|whoami)", "Command Injection")
            ]
            
            for pattern, attack_type in injection_patterns:
                if re.search(pattern, message):
                    alerts.append(self._create_alert(
                        severity="CRITICAL",
                        title=f"{attack_type} Detected",
                        description=f"Suspicious pattern in request: {message[:100]}",
                        mitre_tactic="Initial Access",
                        mitre_technique="T1190",
                        action="Review application logs and WAF rules",
                        source_ip=ip
                    ))
                    break
            
            # Track port scans
            port = log.get("destination_port")
            if port:
                ip_activity[ip]["ports"].add(port)
                if len(ip_activity[ip]["ports"]) >= config.PORT_SCAN_THRESHOLD:
                    alert = self._create_alert(
                        severity="MEDIUM",
                        title=f"Port Scan from {ip}",
                        description=f"Scanned {len(ip_activity[ip]['ports'])} ports",
                        mitre_tactic="Discovery",
                        mitre_technique="T1046",
                        action="Investigate source IP for reconnaissance",
                        source_ip=ip
                    )
                    alerts.append(alert)
                    ip_activity[ip]["ports"].clear()  # Alert once
            
            # Check for PII leakage
            if LogParser.detect_pii(message):
                alerts.append(self._create_alert(
                    severity="CRITICAL",
                    title="Potential PII Data Leak",
                    description=f"Sensitive data found in logs from {ip}",
                    mitre_tactic="Exfiltration",
                    mitre_technique="T1020",
                    action="Review log retention policies and redact PII",
                    source_ip=ip
                ))
            
            # Check suspicious user agents
            ua = log.get("user_agent", "")
            for suspicious_ua in config.SUSPICIOUS_USER_AGENTS:
                if suspicious_ua.lower() in ua.lower():
                    alerts.append(self._create_alert(
                        severity="MEDIUM",
                        title=f"Suspicious User Agent: {suspicious_ua}",
                        description=f"Automated tool detected from {ip}",
                        mitre_tactic="Initial Access",
                        mitre_technique="T1595",
                        action="Verify if this is authorized scanning",
                        source_ip=ip
                    ))
                    break
        
        # Correlation: multiple low severity events from same IP
        for ip, activity in ip_activity.items():
            risk_score = (activity["failed_logins"] * 2 + len(activity["ports"]) * 0.5 + activity["requests"] * 0.1)
            if risk_score > 10:
                alerts.append(self._create_alert(
                    severity="HIGH",
                    title=f"High Risk Activity from {ip}",
                    description=f"Aggregate risk score: {risk_score:.1f}",
                    mitre_tactic="Command and Control",
                    mitre_technique="T1071",
                    action="Add IP to watchlist and monitor closely",
                    source_ip=ip
                ))
        
        return alerts
    
    def _create_alert(self, severity: str, title: str, description: str, 
                     mitre_tactic: str, mitre_technique: str, action: str, source_ip: str = None) -> Dict:
        return {
            "severity": severity,
            "title": title,
            "description": description,
            "mitre_tactic": mitre_tactic,
            "mitre_technique": mitre_technique,
            "recommended_action": action,
            "source_ip": source_ip,
            "timestamp": datetime.utcnow()
        }

class ReportGenerator:
    """Generate professional reports"""
    
    @staticmethod
    def generate_security_summary(logs: List[Dict], alerts: List[Dict]) -> str:
        """Generate HTML report"""
        total_logs = len(logs)
        unique_ips = len(set(l.get("source_ip") for l in logs if l.get("source_ip")))
        critical_alerts = len([a for a in alerts if a.get("severity") == "CRITICAL"])
        high_alerts = len([a for a in alerts if a.get("severity") == "HIGH"])
        
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Cedar Financial Security Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
                .container {{ max-width: 1200px; margin: auto; background: white; padding: 30px; border-radius: 10px; }}
                h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }}
                .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin: 30px 0; }}
                .stat-card {{ background: #ecf0f1; padding: 20px; border-radius: 8px; text-align: center; }}
                .stat-number {{ font-size: 32px; font-weight: bold; color: #2c3e50; }}
                .stat-label {{ color: #7f8c8d; margin-top: 10px; }}
                .alert-critical {{ background: #e74c3c; color: white; padding: 15px; margin: 10px 0; border-radius: 5px; }}
                .alert-high {{ background: #e67e22; color: white; padding: 15px; margin: 10px 0; border-radius: 5px; }}
                .alert-medium {{ background: #f39c12; color: white; padding: 15px; margin: 10px 0; border-radius: 5px; }}
                .footer {{ margin-top: 40px; text-align: center; color: #95a5a6; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>Cedar Financial - Security Incident Report</h1>
                <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                
                <div class="stats">
                    <div class="stat-card">
                        <div class="stat-number">{total_logs}</div>
                        <div class="stat-label">Total Logs Analyzed</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-number">{unique_ips}</div>
                        <div class="stat-label">Unique Source IPs</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-number">{critical_alerts}</div>
                        <div class="stat-label">Critical Alerts</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-number">{high_alerts}</div>
                        <div class="stat-label">High Alerts</div>
                    </div>
                </div>
                
                <h2>Critical Alerts</h2>
                {''.join([f'<div class="alert-critical"><strong>{a["title"]}</strong><br>{a["description"]}<br><em>Action: {a["recommended_action"]}</em></div>' for a in alerts if a.get("severity") == "CRITICAL"]) or '<p>No critical alerts</p>'}
                
                <h2>High Priority Alerts</h2>
                {''.join([f'<div class="alert-high"><strong>{a["title"]}</strong><br>{a["description"]}</div>' for a in alerts if a.get("severity") == "HIGH"]) or '<p>No high alerts</p>'}
                
                <div class="footer">
                    <p>This report is automatically generated by Cedar Financial Security Auditor</p>
                    <p>MITRE ATT&CK Framework references included for investigation guidance</p>
                </div>
            </div>
        </body>
        </html>
        """
        return html

# Initialize engine
parser = LogParser()
analyzer = ThreatAnalyzer()
report_gen = ReportGenerator()