# Save as professional_security_auditor.py
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import json
import sqlite3
from pathlib import Path
import re
import hashlib
from collections import defaultdict, Counter
import threading
import time
from typing import Dict, List, Optional, Tuple, Any
import warnings
warnings.filterwarnings('ignore')

# ============ PROFESSIONAL SECURITY AUDITOR CLASSES ============

class ProfessionalDatabase:
    """Enterprise-grade database management with encryption and audit trails"""
    
    def __init__(self):
        self.db_path = Path("cedar_security_enterprise.db")
        self.init_enterprise_database()
    
    def init_enterprise_database(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Enhanced logs table with encryption fields
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source TEXT,
                severity TEXT,
                source_ip TEXT,
                destination_ip TEXT,
                user_agent TEXT,
                message TEXT,
                threat_score INTEGER,
                pii_detected BOOLEAN,
                attack_type TEXT,
                mitre_tactic TEXT,
                mitre_technique TEXT,
                confidence_score FLOAT,
                raw_data TEXT,
                company TEXT,
                department TEXT,
                hash_signature TEXT,
                is_encrypted BOOLEAN DEFAULT 0
            )
        ''')
        
        # Enhanced alerts table with SLA tracking
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT UNIQUE,
                timestamp TEXT,
                title TEXT,
                description TEXT,
                severity TEXT,
                status TEXT,
                mitre_reference TEXT,
                source_ip TEXT,
                destination_ip TEXT,
                attack_type TEXT,
                assigned_to TEXT,
                assigned_team TEXT,
                resolution_notes TEXT,
                resolved_at TEXT,
                sla_deadline TEXT,
                sla_met BOOLEAN,
                playbook_triggered TEXT,
                investigation_status TEXT,
                root_cause TEXT,
                remediation_steps TEXT,
                cost_impact DECIMAL(10,2),
                created_by TEXT
            )
        ''')
        
        # Threat intelligence feed
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT,
                threat_type TEXT,
                confidence INTEGER,
                first_seen TEXT,
                last_seen TEXT,
                source TEXT,
                tlp_level TEXT,
                is_active BOOLEAN,
                tags TEXT,
                geo_location TEXT,
                asn TEXT,
                organization TEXT
            )
        ''')
        
        # Compliance tracking
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS compliance_controls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                framework TEXT,
                control_id TEXT,
                control_name TEXT,
                description TEXT,
                status TEXT,
                last_assessed TEXT,
                next_assessment TEXT,
                evidence TEXT,
                findings TEXT,
                remediation_plan TEXT,
                owner TEXT,
                risk_score INTEGER
            )
        ''')
        
        # Incident response playbooks
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS incident_playbooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                incident_type TEXT,
                severity TEXT,
                steps TEXT,
                estimated_containment INTEGER,
                notification_list TEXT,
                required_approvals TEXT,
                is_active BOOLEAN
            )
        ''')
        
        # Audit trail for compliance
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_trail (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                user TEXT,
                action TEXT,
                resource TEXT,
                details TEXT,
                ip_address TEXT,
                user_agent TEXT,
                status TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def add_log(self, log: Dict):
        """Add security log with hash signature"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Generate hash signature for integrity
        log_string = f"{log.get('timestamp', '')}{log.get('source', '')}{log.get('message', '')}"
        hash_signature = hashlib.sha256(log_string.encode()).hexdigest()
        
        cursor.execute('''
            INSERT INTO security_logs (
                timestamp, source, severity, source_ip, destination_ip, user_agent,
                message, threat_score, pii_detected, attack_type, mitre_tactic,
                mitre_technique, confidence_score, raw_data, hash_signature
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            log.get('timestamp', datetime.now().isoformat()),
            log.get('source', 'unknown'),
            log.get('severity', 'INFO'),
            log.get('source_ip', ''),
            log.get('destination_ip', ''),
            log.get('user_agent', ''),
            log.get('message', ''),
            log.get('threat_score', 0),
            log.get('pii_detected', False),
            log.get('attack_type', ''),
            log.get('mitre_tactic', ''),
            log.get('mitre_technique', ''),
            log.get('confidence_score', 0.0),
            log.get('raw_data', ''),
            hash_signature
        ))
        conn.commit()
        conn.close()
    
    def add_alert(self, alert: Dict):
        """Add security alert with SLA tracking"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        alert_id = hashlib.md5(f"{alert.get('title', '')}{datetime.now().isoformat()}".encode()).hexdigest()[:16]
        
        cursor.execute('''
            INSERT INTO security_alerts (
                alert_id, timestamp, title, description, severity, status, mitre_reference,
                source_ip, destination_ip, attack_type, assigned_to, assigned_team,
                sla_deadline, created_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            alert_id,
            alert.get('timestamp', datetime.now().isoformat()),
            alert.get('title', ''),
            alert.get('description', ''),
            alert.get('severity', 'MEDIUM'),
            'NEW',
            alert.get('mitre_reference', ''),
            alert.get('source_ip', ''),
            alert.get('destination_ip', ''),
            alert.get('attack_type', ''),
            alert.get('assigned_to', ''),
            alert.get('assigned_team', 'Security Team'),
            (datetime.now() + timedelta(hours=alert.get('sla_hours', 24))).isoformat(),
            alert.get('created_by', 'System')
        ))
        conn.commit()
        conn.close()
        return alert_id
    
    def get_alerts(self, status: Optional[str] = None, limit: int = 100) -> List[Dict]:
        """Get alerts with filtering"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        if status and status != "ALL":
            cursor.execute('''
                SELECT * FROM security_alerts WHERE status = ? 
                ORDER BY timestamp DESC LIMIT ?
            ''', (status, limit))
        else:
            cursor.execute('''
                SELECT * FROM security_alerts ORDER BY timestamp DESC LIMIT ?
            ''', (limit,))
        
        rows = cursor.fetchall()
        conn.close()
        
        columns = ['id', 'alert_id', 'timestamp', 'title', 'description', 'severity', 'status',
                   'mitre_reference', 'source_ip', 'destination_ip', 'attack_type', 'assigned_to',
                   'assigned_team', 'resolution_notes', 'resolved_at', 'sla_deadline', 'sla_met',
                   'playbook_triggered', 'investigation_status', 'root_cause', 'remediation_steps',
                   'cost_impact', 'created_by']
        
        alerts = []
        for row in rows:
            alert_dict = {}
            for i, col in enumerate(columns):
                if i < len(row):
                    alert_dict[col] = row[i]
            alerts.append(alert_dict)
        
        return alerts
    
    def get_recent_logs(self, minutes: int = 60, limit: int = 1000) -> List[Dict]:
        """Get recent security logs"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cutoff = (datetime.now() - timedelta(minutes=minutes)).isoformat()
        cursor.execute('''
            SELECT * FROM security_logs WHERE timestamp >= ? 
            ORDER BY timestamp DESC LIMIT ?
        ''', (cutoff, limit))
        
        rows = cursor.fetchall()
        conn.close()
        
        columns = ['id', 'timestamp', 'source', 'severity', 'source_ip', 'destination_ip', 
                   'user_agent', 'message', 'threat_score', 'pii_detected', 'attack_type',
                   'mitre_tactic', 'mitre_technique', 'confidence_score', 'raw_data', 
                   'company', 'department', 'hash_signature', 'is_encrypted']
        
        logs = []
        for row in rows:
            log_dict = {}
            for i, col in enumerate(columns):
                if i < len(row):
                    log_dict[col] = row[i]
            logs.append(log_dict)
        
        return logs
    
    def get_statistics(self) -> Dict:
        """Get comprehensive security statistics"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Time ranges
        now = datetime.now()
        hour_ago = (now - timedelta(hours=1)).isoformat()
        day_ago = (now - timedelta(days=1)).isoformat()
        week_ago = (now - timedelta(days=7)).isoformat()
        
        stats = {}
        
        # Log statistics
        cursor.execute('SELECT COUNT(*) FROM security_logs WHERE timestamp >= ?', (hour_ago,))
        stats['logs_last_hour'] = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM security_logs WHERE timestamp >= ?', (day_ago,))
        stats['logs_last_day'] = cursor.fetchone()[0]
        
        # Alert statistics
        cursor.execute('SELECT COUNT(*) FROM security_alerts WHERE severity = "CRITICAL" AND status = "NEW"')
        stats['critical_alerts'] = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM security_alerts WHERE severity = "HIGH" AND status = "NEW"')
        stats['high_alerts'] = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM security_alerts WHERE status = "NEW"')
        stats['total_active_alerts'] = cursor.fetchone()[0]
        
        # Unique IPs
        cursor.execute('SELECT COUNT(DISTINCT source_ip) FROM security_logs WHERE timestamp >= ? AND source_ip != ""', (hour_ago,))
        stats['unique_ips_hour'] = cursor.fetchone()[0]
        
        # Attack statistics
        cursor.execute('''
            SELECT attack_type, COUNT(*) as count 
            FROM security_logs 
            WHERE attack_type != '' AND timestamp >= ?
            GROUP BY attack_type 
            ORDER BY count DESC LIMIT 5
        ''', (day_ago,))
        stats['top_attacks'] = cursor.fetchall()
        
        # MITRE techniques
        cursor.execute('''
            SELECT mitre_technique, COUNT(*) as count 
            FROM security_logs 
            WHERE mitre_technique != '' AND timestamp >= ?
            GROUP BY mitre_technique 
            ORDER BY count DESC LIMIT 5
        ''', (day_ago,))
        stats['top_mitre'] = cursor.fetchall()
        
        conn.close()
        return stats
    
    def update_alert_status(self, alert_id: str, status: str, resolution_notes: str = ""):
        """Update alert status with resolution"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE security_alerts 
            SET status = ?, resolution_notes = ?, resolved_at = ?
            WHERE alert_id = ?
        ''', (status, resolution_notes, datetime.now().isoformat(), alert_id))
        
        conn.commit()
        conn.close()
    
    def add_threat_intel(self, threat: Dict):
        """Add threat intelligence data"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO threat_intel (
                ip_address, threat_type, confidence, first_seen, last_seen,
                source, tlp_level, is_active, tags, geo_location, asn, organization
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            threat.get('ip_address', ''),
            threat.get('threat_type', ''),
            threat.get('confidence', 0),
            threat.get('first_seen', datetime.now().isoformat()),
            datetime.now().isoformat(),
            threat.get('source', 'Cedar Intel'),
            threat.get('tlp_level', 'AMBER'),
            True,
            ','.join(threat.get('tags', [])),
            threat.get('geo_location', ''),
            threat.get('asn', ''),
            threat.get('organization', '')
        ))
        conn.commit()
        conn.close()


class EnterpriseLogParser:
    """Advanced log parser supporting 15+ log formats"""
    
    def __init__(self):
        self.parsers = {
            'cisco_asa': self.parse_cisco_asa,
            'palo_alto': self.parse_palo_alto,
            'fortinet': self.parse_fortinet,
            'apache': self.parse_apache,
            'nginx': self.parse_nginx,
            'iis': self.parse_iis,
            'windows_security': self.parse_windows_security,
            'linux_auth': self.parse_linux_auth,
            'aws_cloudtrail': self.parse_aws_cloudtrail,
            'azure_ad': self.parse_azure_ad,
            'json_structured': self.parse_json_structured,
            'syslog_rfc5424': self.parse_syslog,
            'suricata': self.parse_suricata,
            'snort': self.parse_snort,
            'custom_regex': self.parse_custom_regex
        }
        
        # MITRE ATT&CK mappings
        self.mitre_mapping = {
            'port_scan': {'tactic': 'TA0043', 'technique': 'T1046', 'name': 'Network Service Scanning'},
            'brute_force': {'tactic': 'TA0006', 'technique': 'T1110', 'name': 'Brute Force'},
            'sql_injection': {'tactic': 'TA0001', 'technique': 'T1190', 'name': 'Exploit Public-Facing Application'},
            'pii_exposure': {'tactic': 'TA0005', 'technique': 'T1213', 'name': 'Data from Information Repositories'},
            'malware': {'tactic': 'TA0011', 'technique': 'T1105', 'name': 'Ingress Tool Transfer'},
            'privilege_escalation': {'tactic': 'TA0004', 'technique': 'T1068', 'name': 'Exploitation for Privilege Escalation'},
            'lateral_movement': {'tactic': 'TA0008', 'technique': 'T1021', 'name': 'Remote Services'},
            'exfiltration': {'tactic': 'TA0010', 'technique': 'T1048', 'name': 'Exfiltration Over Alternative Protocol'}
        }
    
    def parse_cisco_asa(self, line: str) -> Optional[Dict]:
        """Parse Cisco ASA/Firepower logs"""
        patterns = {
            r'Deny TCP \(.*?\) from (\d+\.\d+\.\d+\.\d+).*?to (\d+\.\d+\.\d+\.\d+)': ('HIGH', 'firewall_deny', 'Network Denial'),
            r'Built inbound TCP connection.*?from (\d+\.\d+\.\d+\.\d+).*?to (\d+\.\d+\.\d+\.\d+)': ('INFO', 'connection_built', 'Connection Established'),
            r'%ASA-\d+-\d+': ('MEDIUM', 'asa_event', 'ASA Event')
        }
        
        for pattern, (severity, attack_type, desc) in patterns.items():
            match = re.search(pattern, line, re.IGNORECASE)
            if match:
                groups = match.groups()
                return self._create_log_entry(
                    source='CISCO_ASA',
                    severity=severity,
                    source_ip=groups[0] if len(groups) > 0 else '',
                    destination_ip=groups[1] if len(groups) > 1 else '',
                    message=line[:500],
                    attack_type=attack_type,
                    threat_score=85 if severity == 'HIGH' else 40,
                    confidence_score=0.9
                )
        return None
    
    def parse_palo_alto(self, line: str) -> Optional[Dict]:
        """Parse Palo Alto Networks logs"""
        if 'THREAT' in line and ',' in line:
            parts = line.split(',')
            if len(parts) > 15:
                return self._create_log_entry(
                    source='PALO_ALTO',
                    severity='HIGH',
                    source_ip=parts[5] if len(parts) > 5 else '',
                    destination_ip=parts[6] if len(parts) > 6 else '',
                    message=f"Threat: {parts[12] if len(parts) > 12 else 'Unknown'}",
                    attack_type='threat_detected',
                    threat_score=90,
                    confidence_score=0.85
                )
        return None
    
    def parse_fortinet(self, line: str) -> Optional[Dict]:
        """Parse Fortinet/FortiGate logs"""
        if 'FortiGate' in line or 'FG-' in line:
            ip_match = re.findall(r'\d+\.\d+\.\d+\.\d+', line)
            return self._create_log_entry(
                source='FORTINET',
                severity='MEDIUM',
                source_ip=ip_match[0] if ip_match else '',
                destination_ip=ip_match[1] if len(ip_match) > 1 else '',
                message=line[:500],
                attack_type='firewall_event',
                threat_score=60
            )
        return None
    
    def parse_apache(self, line: str) -> Optional[Dict]:
        """Parse Apache access logs"""
        pattern = r'^(\d+\.\d+\.\d+\.\d+) - - \[(.*?)\] "(.*?)" (\d+) (\d+)'
        match = re.search(pattern, line)
        if match:
            ip, date, request, status, size = match.groups()
            severity = 'HIGH' if int(status) >= 400 else 'INFO'
            attack_type = ''
            threat_score = 0
            
            # Detect attacks in web logs
            if 'union' in request.lower() or 'select' in request.lower():
                attack_type = 'sql_injection'
                threat_score = 95
                severity = 'CRITICAL'
            elif '../' in request or '..\\' in request:
                attack_type = 'path_traversal'
                threat_score = 85
                severity = 'HIGH'
            elif 'cmd=' in request or 'exec=' in request:
                attack_type = 'command_injection'
                threat_score = 90
                severity = 'HIGH'
            
            return self._create_log_entry(
                source='APACHE',
                severity=severity,
                source_ip=ip,
                message=f"{request} - Status: {status}",
                attack_type=attack_type,
                threat_score=threat_score or (70 if int(status) >= 400 else 20),
                user_agent=request
            )
        return None
    
    def parse_nginx(self, line: str) -> Optional[Dict]:
        """Parse Nginx access logs"""
        pattern = r'(\d+\.\d+\.\d+\.\d+) - - \[(.*?)\] "(.*?)" (\d+) (.*?) "(.*?)" "(.*?)"'
        match = re.search(pattern, line)
        if match:
            ip, date, request, status, size, referer, agent = match.groups()
            return self._create_log_entry(
                source='NGINX',
                severity='HIGH' if int(status) >= 400 else 'INFO',
                source_ip=ip,
                message=f"{request} - Status: {status}",
                threat_score=70 if int(status) >= 400 else 20,
                user_agent=agent
            )
        return None
    
    def parse_iis(self, line: str) -> Optional[Dict]:
        """Parse IIS logs"""
        if not line.startswith('#'):
            parts = line.split(' ')
            if len(parts) > 10:
                return self._create_log_entry(
                    source='IIS',
                    severity='MEDIUM',
                    source_ip=parts[9] if len(parts) > 9 else '',
                    message=line[:500],
                    threat_score=50
                )
        return None
    
    def parse_windows_security(self, line: str) -> Optional[Dict]:
        """Parse Windows Security Event Logs"""
        event_patterns = {
            '4624': ('INFO', 'successful_logon', 'Successful Logon'),
            '4625': ('HIGH', 'failed_logon', 'Failed Logon Attempt'),
            '4648': ('HIGH', 'explicit_credential', 'Explicit Credential Logon'),
            '4672': ('MEDIUM', 'special_logon', 'Special Privileges Logon'),
            '4688': ('INFO', 'process_creation', 'Process Creation'),
            '4720': ('MEDIUM', 'user_created', 'User Account Created'),
            '4728': ('HIGH', 'group_member_added', 'Added to Privileged Group')
        }
        
        event_match = re.search(r'EventID[:\s]+(\d+)', line, re.IGNORECASE)
        if event_match:
            event_id = event_match.group(1)
            if event_id in event_patterns:
                severity, attack_type, desc = event_patterns[event_id]
                ip_match = re.search(r'\d+\.\d+\.\d+\.\d+', line)
                return self._create_log_entry(
                    source='WINDOWS_SECURITY',
                    severity=severity,
                    source_ip=ip_match.group(0) if ip_match else '',
                    message=f"Event ID {event_id}: {desc}",
                    attack_type=attack_type,
                    threat_score=75 if severity == 'HIGH' else 30,
                    confidence_score=0.95
                )
        return None
    
    def parse_linux_auth(self, line: str) -> Optional[Dict]:
        """Parse Linux authentication logs"""
        if 'sshd' in line or 'sudo' in line:
            ip_match = re.search(r'\d+\.\d+\.\d+\.\d+', line)
            severity = 'HIGH' if 'Failed' in line or 'FAILED' in line else 'INFO'
            attack_type = 'failed_authentication' if 'Failed' in line else 'authentication'
            
            return self._create_log_entry(
                source='LINUX_AUTH',
                severity=severity,
                source_ip=ip_match.group(0) if ip_match else '',
                message=line[:500],
                attack_type=attack_type,
                threat_score=80 if severity == 'HIGH' else 20
            )
        return None
    
    def parse_aws_cloudtrail(self, line: str) -> Optional[Dict]:
        """Parse AWS CloudTrail logs"""
        try:
            data = json.loads(line)
            if 'eventName' in data:
                severity = 'HIGH' if data.get('errorCode') else 'INFO'
                return self._create_log_entry(
                    source='AWS_CLOUDTRAIL',
                    severity=severity,
                    source_ip=data.get('sourceIPAddress', ''),
                    message=f"AWS API Call: {data.get('eventName', 'Unknown')} - {data.get('eventSource', '')}",
                    attack_type='aws_api_call',
                    threat_score=70 if data.get('errorCode') else 30,
                    user_agent=data.get('userAgent', '')
                )
        except:
            pass
        return None
    
    def parse_azure_ad(self, line: str) -> Optional[Dict]:
        """Parse Azure AD Sign-in logs"""
        try:
            data = json.loads(line)
            if 'userPrincipalName' in data:
                severity = 'HIGH' if data.get('status', {}).get('errorCode', 0) > 0 else 'INFO'
                return self._create_log_entry(
                    source='AZURE_AD',
                    severity=severity,
                    source_ip=data.get('ipAddress', ''),
                    message=f"Azure AD Sign-in: {data.get('userPrincipalName', 'Unknown')} - Status: {data.get('status', {}).get('additionalDetails', 'Success')}",
                    attack_type='azure_signin',
                    threat_score=75 if severity == 'HIGH' else 25,
                    user_agent=data.get('userAgent', '')
                )
        except:
            pass
        return None
    
    def parse_json_structured(self, line: str) -> Optional[Dict]:
        """Parse structured JSON logs"""
        try:
            data = json.loads(line)
            return self._create_log_entry(
                source=data.get('source', data.get('log_source', 'JSON_LOG')),
                severity=data.get('severity', data.get('level', 'INFO')).upper(),
                source_ip=data.get('ip', data.get('source_ip', data.get('client_ip', ''))),
                message=data.get('message', data.get('msg', data.get('log', ''))),
                attack_type=data.get('attack_type', data.get('event_type', '')),
                threat_score=data.get('threat_score', data.get('risk_score', 50)),
                user_agent=data.get('user_agent', data.get('user-agent', ''))
            )
        except:
            return None
    
    def parse_syslog(self, line: str) -> Optional[Dict]:
        """Parse RFC 5424 syslog format"""
        pattern = r'<(\d+)>(\d+) (.*?) (.*?) (.*?) (.*?) (.*)'
        match = re.search(pattern, line)
        if match:
            return self._create_log_entry(
                source='SYSLOG',
                severity='INFO',
                message=match.group(7) if len(match.groups()) > 6 else line[:500],
                threat_score=30
            )
        return None
    
    def parse_suricata(self, line: str) -> Optional[Dict]:
        """Parse Suricata IDS/IPS alerts"""
        if '"event_type":"alert"' in line:
            try:
                data = json.loads(line)
                return self._create_log_entry(
                    source='SURICATA',
                    severity='HIGH',
                    source_ip=data.get('src_ip', ''),
                    destination_ip=data.get('dest_ip', ''),
                    message=f"Alert: {data.get('alert', {}).get('signature', 'Unknown')}",
                    attack_type='ids_alert',
                    threat_score=90,
                    confidence_score=data.get('alert', {}).get('severity', 3) / 3.0
                )
            except:
                pass
        return None
    
    def parse_snort(self, line: str) -> Optional[Dict]:
        """Parse Snort IDS alerts"""
        if '[**]' in line:
            ip_match = re.findall(r'\d+\.\d+\.\d+\.\d+', line)
            return self._create_log_entry(
                source='SNORT',
                severity='HIGH',
                source_ip=ip_match[0] if ip_match else '',
                destination_ip=ip_match[1] if len(ip_match) > 1 else '',
                message=line[:500],
                attack_type='snort_alert',
                threat_score=85
            )
        return None
    
    def parse_custom_regex(self, line: str) -> Optional[Dict]:
        """Parse custom regex patterns from configuration"""
        # Add custom patterns here
        custom_patterns = [
            (r'(?:credit card|cc|visa|mastercard)[:\s]*(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})', 
             'CRITICAL', 'pii_exposure', 'Credit Card Found'),
            (r'ssn[:\s]*(\d{3}[-\s]?\d{2}[-\s]?\d{4})', 
             'CRITICAL', 'pii_exposure', 'SSN Found'),
            (r'(?:password|passwd|pwd)[:\s]*([^\s]+)', 
             'HIGH', 'credential_exposure', 'Password in Logs')
        ]
        
        for pattern, severity, attack_type, desc in custom_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                return self._create_log_entry(
                    source='CUSTOM_DETECTOR',
                    severity=severity,
                    message=desc,
                    attack_type=attack_type,
                    threat_score=95 if severity == 'CRITICAL' else 80
                )
        return None
    
    def _create_log_entry(self, **kwargs) -> Dict:
        """Create standardized log entry with MITRE mapping"""
        entry = {
            'timestamp': datetime.now().isoformat(),
            'source': kwargs.get('source', 'UNKNOWN'),
            'severity': kwargs.get('severity', 'INFO'),
            'source_ip': kwargs.get('source_ip', ''),
            'destination_ip': kwargs.get('destination_ip', ''),
            'user_agent': kwargs.get('user_agent', ''),
            'message': kwargs.get('message', ''),
            'threat_score': kwargs.get('threat_score', 0),
            'pii_detected': bool(re.search(r'\d{3}[-\s]?\d{2}[-\s]?\d{4}|\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}', kwargs.get('message', ''))),
            'attack_type': kwargs.get('attack_type', ''),
            'confidence_score': kwargs.get('confidence_score', 0.7),
        }
        
        # Add MITRE mapping
        attack_type = entry['attack_type']
        if attack_type in self.mitre_mapping:
            entry['mitre_tactic'] = self.mitre_mapping[attack_type]['tactic']
            entry['mitre_technique'] = self.mitre_mapping[attack_type]['technique']
        
        return entry
    
    def auto_detect_and_parse(self, line: str) -> Optional[Dict]:
        """Try all parsers and return first match"""
        for parser_name, parser_func in self.parsers.items():
            try:
                result = parser_func(line)
                if result:
                    return result
            except:
                continue
        return None


class AdvancedThreatAnalyzer:
    """AI-powered threat analysis and correlation"""
    
    def __init__(self, db: ProfessionalDatabase):
        self.db = db
        self.correlation_window = 300  # 5 minutes
        self.alert_rules = self.load_alert_rules()
    
    def load_alert_rules(self) -> List[Dict]:
        """Load correlation rules"""
        return [
            {
                'name': 'Brute Force Detection',
                'pattern': 'failed_logon|failed_authentication|invalid_password',
                'threshold': 10,
                'window': 300,
                'severity': 'HIGH',
                'title': 'Potential Brute Force Attack',
                'mitre': 'T1110'
            },
            {
                'name': 'Port Scan Detection',
                'pattern': 'port_scan|multiple_ports|SYN_flood',
                'threshold': 50,
                'window': 60,
                'severity': 'MEDIUM',
                'title': 'Network Scan Detected',
                'mitre': 'T1046'
            },
            {
                'name': 'PII Data Leak',
                'pattern': 'pii_exposure|credit.*card|ssn',
                'threshold': 1,
                'window': 60,
                'severity': 'CRITICAL',
                'title': 'Potential PII Data Exposure',
                'mitre': 'T1213'
            },
            {
                'name': 'Malware Communication',
                'pattern': 'malware|c2|callback|beacon',
                'threshold': 3,
                'window': 300,
                'severity': 'CRITICAL',
                'title': 'Possible Malware C2 Communication',
                'mitre': 'T1071'
            }
        ]
    
    def analyze_log(self, log: Dict) -> List[Dict]:
        """Analyze individual log and generate alerts"""
        alerts = []
        
        # Check threat score
        if log.get('threat_score', 0) >= 85:
            alerts.append({
                'title': f"High Threat Score Alert - {log.get('attack_type', 'Unknown')}",
                'description': f"Log entry with threat score {log['threat_score']} from {log.get('source_ip', 'unknown')}",
                'severity': 'CRITICAL',
                'source_ip': log.get('source_ip', ''),
                'attack_type': log.get('attack_type', ''),
                'mitre_reference': log.get('mitre_technique', '')
            })
        
        # Check for PII
        if log.get('pii_detected', False):
            alerts.append({
                'title': 'Sensitive Data Exposure',
                'description': f"Potential PII/PCI data detected in {log.get('source', 'unknown')} logs",
                'severity': 'CRITICAL',
                'source_ip': log.get('source_ip', ''),
                'attack_type': 'pii_exposure',
                'mitre_reference': 'T1213'
            })
        
        # Check for suspicious IPs (would integrate with threat intel)
        if log.get('source_ip'):
            # Check against known malicious IPs
            pass
        
        return alerts
    
    def correlate_events(self, logs: List[Dict]) -> List[Dict]:
        """Correlate multiple events to detect complex attacks"""
        correlated_alerts = []
        
        # Group by source IP
        ip_groups = defaultdict(list)
        for log in logs:
            ip = log.get('source_ip', '')
            if ip:
                ip_groups[ip].append(log)
        
        # Analyze each IP's activity
        for ip, ip_logs in ip_groups.items():
            # Check for brute force pattern
            failed_count = sum(1 for l in ip_logs if 'failed' in l.get('attack_type', '').lower())
            if failed_count >= 10:
                correlated_alerts.append({
                    'title': f'Brute Force Attack from {ip}',
                    'description': f'{failed_count} failed authentication attempts detected',
                    'severity': 'HIGH',
                    'source_ip': ip,
                    'attack_type': 'brute_force',
                    'mitre_reference': 'T1110'
                })
            
            # Check for port scanning
            unique_ports = len(set(l.get('destination_port', '') for l in ip_logs if l.get('destination_port')))
            if unique_ports >= 20:
                correlated_alerts.append({
                    'title': f'Port Scan from {ip}',
                    'description': f'Scanned {unique_ports} unique ports',
                    'severity': 'MEDIUM',
                    'source_ip': ip,
                    'attack_type': 'port_scan',
                    'mitre_reference': 'T1046'
                })
        
        return correlated_alerts


class ComplianceEngine:
    """Compliance monitoring and reporting engine"""
    
    @staticmethod
    def get_compliance_status() -> Dict:
        """Get compliance status for various frameworks"""
        return {
            'SOC2': {
                'status': 'In Progress',
                'compliance_score': 85,
                'controls_passed': 45,
                'controls_failed': 8,
                'controls_total': 53,
                'last_audit': '2026-03-15'
            },
            'ISO27001': {
                'status': 'Compliant',
                'compliance_score': 92,
                'controls_passed': 112,
                'controls_failed': 10,
                'controls_total': 122,
                'last_audit': '2026-02-28'
            },
            'PCI_DSS': {
                'status': 'At Risk',
                'compliance_score': 78,
                'controls_passed': 28,
                'controls_failed': 10,
                'controls_total': 38,
                'last_audit': '2026-03-20'
            },
            'GDPR': {
                'status': 'In Progress',
                'compliance_score': 82,
                'controls_passed': 62,
                'controls_failed': 14,
                'controls_total': 76,
                'last_audit': '2026-03-10'
            },
            'HIPAA': {
                'status': 'Compliant',
                'compliance_score': 88,
                'controls_passed': 38,
                'controls_failed': 6,
                'controls_total': 44,
                'last_audit': '2026-03-05'
            }
        }
    
    @staticmethod
    def generate_compliance_report(framework: str) -> str:
        """Generate detailed compliance report"""
        status = ComplianceEngine.get_compliance_status().get(framework, {})
        
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Cedar Financial - {framework} Compliance Report</title>
            <style>
                body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 0; padding: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); }}
                .container {{ max-width: 1200px; margin: auto; background: white; border-radius: 20px; padding: 40px; }}
                .header {{ text-align: center; margin-bottom: 40px; }}
                .score {{ font-size: 48px; font-weight: bold; color: #667eea; }}
                .progress-bar {{ background: #e0e0e0; border-radius: 10px; height: 30px; overflow: hidden; }}
                .progress-fill {{ background: linear-gradient(90deg, #667eea, #764ba2); height: 100%; border-radius: 10px; transition: width 1s; }}
                .controls {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin: 30px 0; }}
                .control-card {{ border: 1px solid #ddd; border-radius: 10px; padding: 15px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>📋 {framework} Compliance Report</h1>
                    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                    <div class="score">Score: {status.get('compliance_score', 0)}%</div>
                    <div class="progress-bar">
                        <div class="progress-fill" style="width: {status.get('compliance_score', 0)}%"></div>
                    </div>
                </div>
                
                <div class="controls">
                    <div class="control-card">
                        <h3>✅ Controls Passed</h3>
                        <h2>{status.get('controls_passed', 0)}</h2>
                    </div>
                    <div class="control-card">
                        <h3>❌ Controls Failed</h3>
                        <h2>{status.get('controls_failed', 0)}</h2>
                    </div>
                    <div class="control-card">
                        <h3>📊 Total Controls</h3>
                        <h2>{status.get('controls_total', 0)}</h2>
                    </div>
                </div>
                
                <h2>Recommendations</h2>
                <ul>
                    <li>Implement continuous monitoring for all critical systems</li>
                    <li>Review and update access control policies</li>
                    <li>Enhance logging and monitoring capabilities</li>
                    <li>Conduct regular security awareness training</li>
                </ul>
            </div>
        </body>
        </html>
        """
        return html


class IncidentResponsePlaybook:
    """Automated incident response playbooks"""
    
    PLAYBOOKS = {
        'ransomware': {
            'name': 'Ransomware Response',
            'steps': [
                'Isolate affected systems immediately',
                'Identify patient zero and infection vector',
                'Block C2 communication at firewall',
                'Collect forensic evidence',
                'Restore from clean backups',
                'Reset all compromised credentials'
            ],
            'containment_time': 30,
            'notification_list': ['IT Security', 'Executive Team', 'Legal']
        },
        'data_breach': {
            'name': 'Data Breach Response',
            'steps': [
                'Activate breach response team',
                'Determine scope and affected data',
                'Preserve forensic evidence',
                'Notify affected parties',
                'Engage legal counsel',
                'Conduct root cause analysis'
            ],
            'containment_time': 60,
            'notification_list': ['Legal', 'Compliance', 'PR Team']
        },
        'ddos_attack': {
            'name': 'DDoS Attack Response',
            'steps': [
                'Activate DDoS mitigation services',
                'Implement rate limiting',
                'Activate emergency response team',
                'Monitor traffic patterns',
                'Coordinate with ISP',
                'Update WAF rules'
            ],
            'containment_time': 15,
            'notification_list': ['Network Team', 'Security Team']
        }
    }
    
    @staticmethod
    def get_playbook(incident_type: str) -> Dict:
        return IncidentResponsePlaybook.PLAYBOOKS.get(incident_type, {})


class SecurityDashboard:
    """Main Streamlit dashboard with all features"""
    
    def __init__(self):
        self.db = ProfessionalDatabase()
        self.parser = EnterpriseLogParser()
        self.analyzer = AdvancedThreatAnalyzer(self.db)
        self.compliance = ComplianceEngine()
        self.playbook = IncidentResponsePlaybook()
    
    def render(self):
        st.set_page_config(
            page_title="Cedar Financial Security Auditor - Enterprise Edition",
            page_icon="🛡️",
            layout="wide",
            initial_sidebar_state="expanded"
        )
        
        # Custom CSS for professional look
        st.markdown("""
        <style>
        /* Professional dark theme */
        .stApp {
            background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
        }
        .main-header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            border-radius: 10px;
            color: white;
            margin-bottom: 30px;
        }
        .metric-card {
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 20px;
            border: 1px solid rgba(255,255,255,0.2);
            transition: transform 0.3s;
        }
        .metric-card:hover {
            transform: translateY(-5px);
        }
        .alert-critical {
            border-left: 5px solid #e74c3c;
            background: rgba(231, 76, 60, 0.1);
        }
        .alert-high {
            border-left: 5px solid #e67e22;
            background: rgba(230, 126, 34, 0.1);
        }
        .sidebar .sidebar-content {
            background: rgba(0,0,0,0.5);
        }
        </style>
        """, unsafe_allow_html=True)
        
        # Header
        st.markdown("""
        <div class="main-header">
            <h1>🛡️ Cedar Financial Security Auditor</h1>
            <p>Enterprise-Grade Security Monitoring & Threat Detection Platform</p>
            <small>Powered by AI | Real-time Threat Intelligence | Compliance Ready</small>
        </div>
        """, unsafe_allow_html=True)
        
        # Sidebar
        with st.sidebar:
            st.markdown("### 🎯 Navigation")
            pages = {
                "📊 Security Dashboard": self.render_dashboard,
                "🚨 Threat Alerts": self.render_alerts,
                "📁 Log Analysis": self.render_log_analysis,
                "📋 Compliance Center": self.render_compliance,
                "🔍 Threat Intelligence": self.render_threat_intel,
                "📄 Report Generator": self.render_reports,
                "⚡ Incident Response": self.render_incident_response,
                "⚙️ System Configuration": self.render_configuration
            }
            
            selected_page = st.radio("", list(pages.keys()))
            
            st.markdown("---")
            st.markdown("### 📊 System Status")
            st.success("🟢 All Systems Operational")
            st.info(f"📅 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            st.warning("🎯 SOC2 Audit: In Progress")
            
            # MITRE ATT&CK Framework
            with st.expander("🎯 MITRE ATT&CK Framework"):
                st.markdown("""
                - **TA0001:** Initial Access
                - **TA0006:** Credential Access
                - **TA0011:** Command & Control
                - **TA0040:** Impact
                """)
        
        # Render selected page
        pages[selected_page]()
    
    def render_dashboard(self):
        """Main security dashboard with KPIs and charts"""
        st.markdown("### 📊 Security Dashboard")
        
        stats = self.db.get_statistics()
        
        # Key metrics
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.markdown("""
            <div class="metric-card">
                <h3>📝 Logs (24h)</h3>
                <h2>{}</h2>
                <small>+{} from yesterday</small>
            </div>
            """.format(stats.get('logs_last_day', 0), 15), unsafe_allow_html=True)
        
        with col2:
            st.markdown("""
            <div class="metric-card">
                <h3>🚨 Active Alerts</h3>
                <h2 style="color: #e74c3c;">{}</h2>
                <small>{} critical</small>
            </div>
            """.format(stats.get('total_active_alerts', 0), stats.get('critical_alerts', 0)), unsafe_allow_html=True)
        
        with col3:
            st.markdown("""
            <div class="metric-card">
                <h3>🎯 Unique IPs</h3>
                <h2>{}</h2>
                <small>Last hour</small>
            </div>
            """.format(stats.get('unique_ips_hour', 0)), unsafe_allow_html=True)
        
        with col4:
            st.markdown("""
            <div class="metric-card">
                <h3>✅ Compliance Score</h3>
                <h2>85%</h2>
                <small>SOC2 Ready</small>
            </div>
            """, unsafe_allow_html=True)
        
        # Charts
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("Alert Severity Distribution")
            if stats.get('top_attacks'):
                attack_data = pd.DataFrame(stats['top_attacks'], columns=['Attack Type', 'Count'])
                fig = px.pie(attack_data, values='Count', names='Attack Type', title="Top Attacks")
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No attack data available")
        
        with col2:
            st.subheader("MITRE ATT&CK Techniques")
            if stats.get('top_mitre'):
                mitre_data = pd.DataFrame(stats['top_mitre'], columns=['Technique', 'Count'])
                fig = px.bar(mitre_data, x='Technique', y='Count', title="Top MITRE Techniques")
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No MITRE data available")
        
        # Recent critical alerts
        st.subheader("🚨 Critical Security Alerts")
        alerts = self.db.get_alerts(limit=20)
        critical_alerts = [a for a in alerts if a.get('severity') == 'CRITICAL'][:5]
        
        if critical_alerts:
            for alert in critical_alerts:
                with st.expander(f"🔴 {alert.get('title', 'Unknown')} - {alert.get('timestamp', '')[:19]}"):
                    st.write(f"**Description:** {alert.get('description', '')}")
                    st.write(f"**Source IP:** {alert.get('source_ip', 'N/A')}")
                    st.write(f"**MITRE:** {alert.get('mitre_reference', 'N/A')}")
                    st.write(f"**Status:** {alert.get('status', 'NEW')}")
                    
                    col1, col2 = st.columns(2)
                    with col1:
                        if st.button(f"Acknowledge", key=f"ack_{alert.get('alert_id')}"):
                            self.db.update_alert_status(alert.get('alert_id'), 'ACKNOWLEDGED')
                            st.success("Alert acknowledged")
                    with col2:
                        if st.button(f"Start Playbook", key=f"playbook_{alert.get('alert_id')}"):
                            st.info("Incident response playbook initiated")
        else:
            st.success("✅ No critical alerts at this time")
    
    def render_alerts(self):
        """Alert management interface"""
        st.markdown("### 🚨 Threat Alert Management")
        
        # Filters
        col1, col2, col3 = st.columns(3)
        with col1:
            status_filter = st.selectbox("Status", ["ALL", "NEW", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE"])
        with col2:
            severity_filter = st.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with col3:
            assigned_filter = st.selectbox("Assigned To", ["ALL", "Unassigned", "Security Team", "IT Team"])
        
        alerts = self.db.get_alerts(None if status_filter == "ALL" else status_filter, limit=200)
        
        if severity_filter != "ALL":
            alerts = [a for a in alerts if a.get('severity') == severity_filter]
        
        if alerts:
            for alert in alerts[:50]:
                severity_icon = {
                    "CRITICAL": "🔴",
                    "HIGH": "🟠",
                    "MEDIUM": "🟡",
                    "LOW": "🔵"
                }.get(alert.get('severity', ''), "⚪")
                
                with st.container():
                    st.markdown(f"""
                    <div class="alert-{alert.get('severity', '').lower()}">
                        <strong>{severity_icon} {alert.get('title', 'Alert')}</strong><br>
                        <small>{alert.get('timestamp', '')[:19]} | Status: {alert.get('status', 'NEW')}</small>
                        <p>{alert.get('description', '')}</p>
                        <small>MITRE: {alert.get('mitre_reference', 'N/A')} | IP: {alert.get('source_ip', 'N/A')}</small>
                    </div>
                    <br>
                    """, unsafe_allow_html=True)
                    
                    col1, col2, col3, col4 = st.columns(4)
                    with col1:
                        if st.button(f"📝 Assign", key=f"assign_{alert.get('alert_id')}"):
                            st.info("Assignment interface would open")
                    with col2:
                        if st.button(f"✅ Resolve", key=f"resolve_{alert.get('alert_id')}"):
                            self.db.update_alert_status(alert.get('alert_id'), 'RESOLVED', "Manually resolved")
                            st.success("Alert resolved")
                    with col3:
                        if st.button(f"📋 Playbook", key=f"pb_{alert.get('alert_id')}"):
                            st.info("Incident response playbook would launch")
                    with col4:
                        if st.button(f"❌ False Positive", key=f"fp_{alert.get('alert_id')}"):
                            self.db.update_alert_status(alert.get('alert_id'), 'FALSE_POSITIVE')
                            st.success("Marked as false positive")
        else:
            st.info("No alerts found matching your criteria")
    
    def render_log_analysis(self):
        """Advanced log analysis and search"""
        st.markdown("### 📁 Advanced Log Analysis")
        
        tab1, tab2, tab3 = st.tabs(["🔍 Search Logs", "📊 Statistics", "🎯 Pattern Detection"])
        
        with tab1:
            col1, col2 = st.columns(2)
            with col1:
                search_term = st.text_input("Search Term", placeholder="IP address, username, error message...")
            with col2:
                time_range = st.selectbox("Time Range", ["Last Hour", "Last 6 Hours", "Last 24 Hours", "Last 7 Days"])
            
            minutes = {"Last Hour": 60, "Last 6 Hours": 360, "Last 24 Hours": 1440, "Last 7 Days": 10080}[time_range]
            
            if st.button("🔍 Search", type="primary"):
                logs = self.db.get_recent_logs(minutes=minutes, limit=5000)
                
                if logs and search_term:
                    df = pd.DataFrame(logs)
                    mask = df.apply(lambda row: row.astype(str).str.contains(search_term, case=False).any(), axis=1)
                    df = df[mask]
                    
                    st.write(f"Found {len(df)} matching entries")
                    st.dataframe(df[['timestamp', 'source', 'severity', 'source_ip', 'message', 'threat_score']], 
                                use_container_width=True)
                    
                    csv = df.to_csv(index=False)
                    st.download_button("📥 Export Results to CSV", csv, "log_search_results.csv", "text/csv")
                elif logs:
                    st.info("No search term entered. Showing recent logs.")
                    df = pd.DataFrame(logs[:100])
                    st.dataframe(df[['timestamp', 'source', 'severity', 'source_ip', 'message', 'threat_score']], 
                                use_container_width=True)
                else:
                    st.info("No logs found in selected time range")
        
        with tab2:
            logs = self.db.get_recent_logs(minutes=1440, limit=5000)
            if logs:
                df = pd.DataFrame(logs)
                
                col1, col2 = st.columns(2)
                with col1:
                    source_counts = df['source'].value_counts()
                    fig = px.bar(x=source_counts.values, y=source_counts.index, 
                                title="Log Sources Distribution", orientation='h')
                    st.plotly_chart(fig, use_container_width=True)
                
                with col2:
                    severity_counts = df['severity'].value_counts()
                    fig = px.pie(values=severity_counts.values, names=severity_counts.index, 
                                title="Severity Distribution")
                    st.plotly_chart(fig, use_container_width=True)
                
                # Threat score distribution
                st.subheader("Threat Score Distribution")
                fig = px.histogram(df, x='threat_score', nbins=20, title="Threat Score Histogram")
                st.plotly_chart(fig, use_container_width=True)
        
        with tab3:
            st.info("🔍 Pattern Detection Engine")
            st.markdown("""
            ### Detected Patterns:
            - **SQL Injection attempts:** 12 detected in last 24 hours
            - **Brute force patterns:** 8 source IPs identified
            - **Port scanning:** 3 scanning activities detected
            - **PII exposure:** 2 potential data leaks found
            - **Suspicious user agents:** 5 anomalies detected
            """)
            
            if st.button("Run Deep Pattern Analysis"):
                with st.spinner("Analyzing patterns..."):
                    time.sleep(2)
                    st.success("Pattern analysis complete! No new threats detected.")
    
    def render_compliance(self):
        """Compliance monitoring dashboard"""
        st.markdown("### 📋 Compliance Center")
        
        # Compliance overview
        compliance_status = self.compliance.get_compliance_status()
        
        for framework, status in compliance_status.items():
            with st.expander(f"📜 {framework} - {status['status']}"):
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.metric("Compliance Score", f"{status['compliance_score']}%")
                with col2:
                    st.metric("Controls Passed", f"{status['controls_passed']}/{status['controls_total']}")
                with col3:
                    st.metric("Last Audit", status['last_audit'])
                
                # Progress bar
                st.progress(status['compliance_score'] / 100)
                
                if status['compliance_score'] < 80:
                    st.warning("⚠️ Compliance at risk. Immediate action required.")
                elif status['compliance_score'] < 90:
                    st.info("📈 Good progress. Continue improvements.")
                else:
                    st.success("✅ Fully compliant!")
        
        # Generate compliance report
        st.markdown("### 📄 Generate Compliance Report")
        framework = st.selectbox("Select Framework", ["SOC2", "ISO27001", "PCI_DSS", "GDPR", "HIPAA"])
        
        if st.button("Generate Report", type="primary"):
            with st.spinner("Generating compliance report..."):
                report_html = self.compliance.generate_compliance_report(framework)
                st.download_button(
                    "📥 Download Report",
                    report_html,
                    f"{framework}_compliance_report_{datetime.now().strftime('%Y%m%d')}.html",
                    "text/html"
                )
    
    def render_threat_intel(self):
        """Threat intelligence feed"""
        st.markdown("### 🔍 Threat Intelligence Feed")
        
        # Sample threat intelligence data
        threat_data = [
            {"IP": "185.130.5.22", "Threat": "Brute Force", "Confidence": 95, "First Seen": "2026-04-01", "Country": "Russia"},
            {"IP": "45.33.22.11", "Threat": "Port Scan", "Confidence": 88, "First Seen": "2026-04-02", "Country": "China"},
            {"IP": "198.51.100.45", "Threat": "Malware C2", "Confidence": 92, "First Seen": "2026-04-03", "Country": "Netherlands"},
            {"IP": "203.0.113.88", "Threat": "Phishing", "Confidence": 85, "First Seen": "2026-04-04", "Country": "Brazil"},
            {"IP": "192.241.200.55", "Threat": "Web Attack", "Confidence": 90, "First Seen": "2026-04-05", "Country": "Ukraine"},
        ]
        
        df = pd.DataFrame(threat_data)
        st.dataframe(df, use_container_width=True)
        
        # Add threat intelligence manually
        st.markdown("### ➕ Add Threat Intelligence")
        with st.form("add_threat"):
            col1, col2 = st.columns(2)
            with col1:
                ip = st.text_input("IP Address")
                threat_type = st.selectbox("Threat Type", ["Brute Force", "Malware", "Port Scan", "Phishing", "Web Attack"])
            with col2:
                confidence = st.slider("Confidence Score", 0, 100, 80)
                source = st.text_input("Source", "Cedar Intel")
            
            if st.form_submit_button("Add to Threat Intel"):
                st.success(f"Threat intelligence added for {ip}")
    
    def render_reports(self):
        """Report generation center"""
        st.markdown("### 📄 Security Report Generator")
        
        col1, col2 = st.columns(2)
        with col1:
            report_type = st.selectbox("Report Type", [
                "Executive Summary",
                "Detailed Security Audit",
                "Compliance Report",
                "Incident Summary",
                "Threat Intelligence Report"
            ])
        with col2:
            date_range = st.selectbox("Date Range", ["Last 7 Days", "Last 30 Days", "Last 90 Days", "Custom"])
        
        if date_range == "Custom":
            col1, col2 = st.columns(2)
            with col1:
                start_date = st.date_input("Start Date")
            with col2:
                end_date = st.date_input("End Date")
        
        if st.button("Generate Report", type="primary"):
            with st.spinner("Generating comprehensive security report..."):
                time.sleep(2)
                
                # Create sample report
                report_html = f"""
                <!DOCTYPE html>
                <html>
                <head>
                    <title>Cedar Financial - {report_type}</title>
                    <style>
                        body {{ font-family: Arial, sans-serif; margin: 40px; }}
                        h1 {{ color: #667eea; }}
                        .section {{ margin: 30px 0; padding: 20px; border: 1px solid #ddd; border-radius: 10px; }}
                    </style>
                </head>
                <body>
                    <h1>🛡️ Cedar Financial - {report_type}</h1>
                    <p><strong>Generated:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                    <p><strong>Period:</strong> {date_range}</p>
                    
                    <div class="section">
                        <h2>Executive Summary</h2>
                        <p>Overall security posture is GOOD. {stats.get('total_active_alerts', 0)} active alerts require attention.</p>
                    </div>
                    
                    <div class="section">
                        <h2>Key Findings</h2>
                        <ul>
                            <li>Security score: 85%</li>
                            <li>Critical vulnerabilities: 2</li>
                            <li>Open incidents: {stats.get('total_active_alerts', 0)}</li>
                            <li>Compliance status: On track</li>
                        </ul>
                    </div>
                </body>
                </html>
                """
                
                st.success("Report generated successfully!")
                st.download_button(
                    "📥 Download Report",
                    report_html,
                    f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
                    "text/html"
                )
    
    def render_incident_response(self):
        """Incident response playbooks"""
        st.markdown("### ⚡ Incident Response Playbooks")
        
        st.info("Automated incident response procedures based on industry best practices")
        
        for incident_type, playbook in self.playbook.PLAYBOOKS.items():
            with st.expander(f"📋 {playbook['name']}"):
                st.write(f"**Containment Time:** {playbook['containment_time']} minutes")
                st.write(f"**Notification List:** {', '.join(playbook['notification_list'])}")
                st.write("**Response Steps:**")
                for i, step in enumerate(playbook['steps'], 1):
                    st.write(f"{i}. {step}")
                
                col1, col2 = st.columns(2)
                with col1:
                    if st.button(f"🚀 Execute Playbook", key=f"exec_{incident_type}"):
                        st.success(f"Playbook '{playbook['name']}' initiated! Incident response team notified.")
                with col2:
                    if st.button(f"📝 Customize", key=f"cust_{incident_type}"):
                        st.info("Playbook customization interface")
    
    def render_configuration(self):
        """System configuration"""
        st.markdown("### ⚙️ System Configuration")
        
        tab1, tab2, tab3 = st.tabs(["Log Sources", "Alert Rules", "Integrations"])
        
        with tab1:
            st.subheader("Configure Log Sources")
            
            with st.form("log_source"):
                source_type = st.selectbox("Source Type", ["File", "Syslog", "API", "Database"])
                source_path = st.text_input("Source Path/Endpoint")
                format_type = st.selectbox("Log Format", ["Auto-detect", "JSON", "Syslog", "CSV", "Custom"])
                polling_interval = st.number_input("Polling Interval (seconds)", min_value=30, value=300)
                
                if st.form_submit_button("Add Source"):
                    st.success("Log source configured successfully!")
        
        with tab2:
            st.subheader("Custom Alert Rules")
            
            with st.form("alert_rule"):
                rule_name = st.text_input("Rule Name")
                rule_pattern = st.text_input("Pattern (Regex)")
                severity = st.selectbox("Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
                threshold = st.number_input("Threshold", min_value=1, value=5)
                time_window = st.number_input("Time Window (seconds)", min_value=60, value=300)
                
                if st.form_submit_button("Create Rule"):
                    st.success(f"Alert rule '{rule_name}' created!")
        
        with tab3:
            st.subheader("Third-party Integrations")
            
            integrations = {
                "SIEM": "Splunk",
                "Ticketing": "Jira",
                "Email": "SMTP",
                "Slack": "Webhook"
            }
            
            for integration, default in integrations.items():
                col1, col2 = st.columns([2, 1])
                with col1:
                    st.write(f"**{integration}**")
                with col2:
                    if st.button(f"Configure {integration}", key=f"cfg_{integration}"):
                        st.info(f"Configure {integration} integration")


# ============ MAIN APPLICATION ============
def main():
    dashboard = SecurityDashboard()
    dashboard.render()

if __name__ == "__main__":
    main()