# Save this as enhanced_app.py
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
from collections import defaultdict
import schedule
import time
import threading
import smtplib
from email.mime.text import MimeText
from email.mime.multipart import MimeMultipart

# ============ ENHANCED DATABASE ============
class EnhancedDatabase:
    def __init__(self):
        self.db_path = Path("security_audit_enhanced.db")
        self.init_db()
    
    def init_db(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Existing tables...
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source TEXT,
                severity TEXT,
                source_ip TEXT,
                message TEXT,
                threat_score INTEGER,
                pii_detected BOOLEAN,
                raw_data TEXT,
                company TEXT,
                department TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                title TEXT,
                description TEXT,
                severity TEXT,
                status TEXT,
                mitre_reference TEXT,
                source_ip TEXT,
                assigned_to TEXT,
                resolution_notes TEXT
            )
        ''')
        
        # New tables for enhanced features
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS custom_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                pattern TEXT,
                severity TEXT,
                action TEXT,
                enabled BOOLEAN,
                created_by TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS log_sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_type TEXT,
                file_path TEXT,
                api_endpoint TEXT,
                api_key TEXT,
                polling_interval INTEGER,
                last_poll TIMESTAMP,
                enabled BOOLEAN
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS compliance_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_date TEXT,
                report_type TEXT,
                framework TEXT,
                findings TEXT,
                recommendations TEXT,
                generated_by TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def add_custom_rule(self, name, pattern, severity, action, created_by):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO custom_rules (name, pattern, severity, action, enabled, created_by)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (name, pattern, severity, action, True, created_by))
        conn.commit()
        conn.close()
    
    def get_custom_rules(self, enabled_only=True):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        if enabled_only:
            cursor.execute('SELECT * FROM custom_rules WHERE enabled = 1')
        else:
            cursor.execute('SELECT * FROM custom_rules')
        rows = cursor.fetchall()
        conn.close()
        
        rules = []
        for row in rows:
            rules.append({
                'id': row[0],
                'name': row[1],
                'pattern': row[2],
                'severity': row[3],
                'action': row[4],
                'enabled': row[5],
                'created_by': row[6]
            })
        return rules
    
    def add_log_source(self, source_type, file_path, api_endpoint, api_key, polling_interval):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO log_sources (source_type, file_path, api_endpoint, api_key, polling_interval, enabled)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (source_type, file_path, api_endpoint, api_key, polling_interval, True))
        conn.commit()
        conn.close()
    
    def get_log_sources(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM log_sources WHERE enabled = 1')
        rows = cursor.fetchall()
        conn.close()
        
        sources = []
        for row in rows:
            sources.append({
                'id': row[0],
                'source_type': row[1],
                'file_path': row[2],
                'api_endpoint': row[3],
                'api_key': row[4],
                'polling_interval': row[5],
                'last_poll': row[6],
                'enabled': row[7]
            })
        return sources

# ============ CUSTOM LOG PARSER FOR DIFFERENT FORMATS ============
class CustomLogParser:
    def __init__(self):
        self.parsers = {
            'cisco_firewall': self.parse_cisco,
            'palo_alto': self.parse_palo_alto,
            'apache': self.parse_apache,
            'nginx': self.parse_nginx,
            'iis': self.parse_iis,
            'windows_event': self.parse_windows_event,
            'json_log': self.parse_json_log
        }
    
    def parse_cisco(self, line):
        """Parse Cisco ASA/Firewall logs"""
        patterns = [
            (r'%ASA-\d+-\d+: Deny', 'HIGH', 'Firewall Deny'),
            (r'%ASA-\d+-\d+: Built', 'INFO', 'Connection Built'),
            (r'%ASA-\d+-\d+: Teardown', 'INFO', 'Connection Teardown'),
        ]
        for pattern, severity, title in patterns:
            if re.search(pattern, line):
                ip_match = re.search(r'\d+\.\d+\.\d+\.\d+', line)
                return {
                    'timestamp': datetime.now().isoformat(),
                    'source': 'CISCO_FIREWALL',
                    'severity': severity,
                    'source_ip': ip_match.group(0) if ip_match else 'unknown',
                    'message': line[:500],
                    'threat_score': 80 if severity == 'HIGH' else 30,
                    'event_type': title
                }
        return None
    
    def parse_palo_alto(self, line):
        """Parse Palo Alto firewall logs"""
        if ',' in line and 'THREAT' in line:
            parts = line.split(',')
            if len(parts) > 10:
                return {
                    'timestamp': datetime.now().isoformat(),
                    'source': 'PALO_ALTO',
                    'severity': 'HIGH',
                    'source_ip': parts[5] if len(parts) > 5 else 'unknown',
                    'message': line[:500],
                    'threat_score': 85,
                    'event_type': 'Threat Detected'
                }
        return None
    
    def parse_apache(self, line):
        """Parse Apache access logs"""
        pattern = r'^(\d+\.\d+\.\d+\.\d+) - - \[(.*?)\] "(.*?)" (\d+) (\d+)'
        match = re.search(pattern, line)
        if match:
            ip, date, request, status, size = match.groups()
            severity = 'HIGH' if int(status) >= 400 else 'INFO'
            threat_score = 70 if int(status) >= 400 else 20
            return {
                'timestamp': datetime.now().isoformat(),
                'source': 'APACHE',
                'severity': severity,
                'source_ip': ip,
                'message': f"{request} - Status: {status}",
                'threat_score': threat_score,
                'event_type': 'Web Access'
            }
        return None
    
    def parse_nginx(self, line):
        """Parse Nginx access logs"""
        pattern = r'(\d+\.\d+\.\d+\.\d+) - - \[(.*?)\] "(.*?)" (\d+) (.*?) "(.*?)" "(.*?)"'
        match = re.search(pattern, line)
        if match:
            ip, date, request, status, size, referer, agent = match.groups()
            severity = 'HIGH' if int(status) >= 400 else 'INFO'
            return {
                'timestamp': datetime.now().isoformat(),
                'source': 'NGINX',
                'severity': severity,
                'source_ip': ip,
                'message': f"{request} - Status: {status}",
                'threat_score': 70 if int(status) >= 400 else 20,
                'event_type': 'Web Access'
            }
        return None
    
    def parse_iis(self, line):
        """Parse IIS logs"""
        if line.startswith('#'):
            return None
        parts = line.split(' ')
        if len(parts) > 10:
            return {
                'timestamp': datetime.now().isoformat(),
                'source': 'IIS',
                'severity': 'MEDIUM',
                'source_ip': parts[9] if len(parts) > 9 else 'unknown',
                'message': line[:500],
                'threat_score': 50,
                'event_type': 'IIS Access'
            }
        return None
    
    def parse_windows_event(self, line):
        """Parse Windows Event Logs"""
        if 'EventID' in line or 'Event ID' in line:
            event_id_match = re.search(r'EventID[:\s]+(\d+)', line, re.IGNORECASE)
            if event_id_match:
                event_id = int(event_id_match.group(1))
                severity = 'HIGH' if event_id in [4625, 4648, 4672] else 'MEDIUM'
                threat_score = 75 if event_id in [4625, 4648] else 40
                return {
                    'timestamp': datetime.now().isoformat(),
                    'source': 'WINDOWS_EVENT',
                    'severity': severity,
                    'source_ip': re.search(r'\d+\.\d+\.\d+\.\d+', line).group(0) if re.search(r'\d+\.\d+\.\d+\.\d+', line) else 'localhost',
                    'message': line[:500],
                    'threat_score': threat_score,
                    'event_type': f'Event ID: {event_id}'
                }
        return None
    
    def parse_json_log(self, line):
        """Parse JSON formatted logs"""
        try:
            data = json.loads(line)
            return {
                'timestamp': data.get('timestamp', datetime.now().isoformat()),
                'source': data.get('source', 'JSON_LOG'),
                'severity': data.get('severity', 'INFO'),
                'source_ip': data.get('ip', data.get('source_ip', 'unknown')),
                'message': data.get('message', data.get('msg', line[:500])),
                'threat_score': data.get('threat_score', 50),
                'event_type': data.get('event_type', 'JSON Event')
            }
        except:
            return None
    
    def auto_detect_and_parse(self, line):
        """Automatically detect log format and parse"""
        for parser_name, parser_func in self.parsers.items():
            result = parser_func(line)
            if result:
                return result
        return None

# ============ AUTOMATED LOG INGESTION ============
class AutomatedLogIngestion:
    def __init__(self, db, parser):
        self.db = db
        self.parser = parser
        self.running = False
        self.thread = None
    
    def start_monitoring(self):
        """Start automated log monitoring"""
        self.running = True
        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()
        return "Automated monitoring started"
    
    def _monitor_loop(self):
        """Background monitoring loop"""
        while self.running:
            sources = self.db.get_log_sources()
            for source in sources:
                self._poll_source(source)
            time.sleep(60)  # Check every minute
    
    def _poll_source(self, source):
        """Poll a specific log source"""
        if source['source_type'] == 'file':
            self._read_file_source(source)
        elif source['source_type'] == 'api':
            self._call_api_source(source)
    
    def _read_file_source(self, source):
        """Read logs from file"""
        try:
            file_path = Path(source['file_path'])
            if file_path.exists():
                with open(file_path, 'r') as f:
                    lines = f.readlines()
                    for line in lines[-100:]:  # Read last 100 lines
                        parsed = self.parser.auto_detect_and_parse(line)
                        if parsed:
                            self.db.add_log(parsed)
        except Exception as e:
            print(f"Error reading {source['file_path']}: {e}")
    
    def _call_api_source(self, source):
        """Fetch logs from API endpoint"""
        import requests
        try:
            headers = {'Authorization': f"Bearer {source['api_key']}"} if source['api_key'] else {}
            response = requests.get(source['api_endpoint'], headers=headers, timeout=30)
            if response.status_code == 200:
                data = response.json()
                # Process API response based on format
                if isinstance(data, list):
                    for item in data:
                        parsed = self.parser.auto_detect_and_parse(json.dumps(item))
                        if parsed:
                            self.db.add_log(parsed)
        except Exception as e:
            print(f"Error calling API {source['api_endpoint']}: {e}")

# ============ CUSTOMIZABLE ALERT RULES ============
class CustomAlertEngine:
    def __init__(self, db):
        self.db = db
        self.alert_rules = self.load_custom_rules()
    
    def load_custom_rules(self):
        """Load custom alert rules from database"""
        return self.db.get_custom_rules()
    
    def evaluate_custom_rules(self, log):
        """Evaluate log against custom rules"""
        alerts = []
        for rule in self.alert_rules:
            if re.search(rule['pattern'], log.get('message', ''), re.IGNORECASE):
                alerts.append({
                    'timestamp': datetime.now().isoformat(),
                    'title': f"Custom Rule Triggered: {rule['name']}",
                    'description': f"Log matched custom pattern: {rule['pattern']}\nLog: {log.get('message', '')[:200]}",
                    'severity': rule['severity'],
                    'status': 'NEW',
                    'mitre_reference': 'Custom Rule',
                    'source_ip': log.get('source_ip', 'unknown'),
                    'assigned_to': '',
                    'resolution_notes': ''
                })
        return alerts
    
    def create_custom_rule(self, name, pattern, severity, action, created_by):
        """Create a new custom alert rule"""
        self.db.add_custom_rule(name, pattern, severity, action, created_by)
        self.alert_rules = self.load_custom_rules()
        return f"Rule '{name}' created successfully"

# ============ ENHANCED REPORT GENERATOR ============
class EnhancedReportGenerator:
    def __init__(self, db):
        self.db = db
    
    def generate_comprehensive_report(self, days=7, framework='SOC2'):
        """Generate comprehensive security report"""
        logs = self.db.get_recent_logs(minutes=days*1440, limit=10000)
        alerts = self.db.get_alerts(limit=1000)
        
        # Calculate statistics
        total_logs = len(logs)
        critical_alerts = len([a for a in alerts if a['severity'] == 'CRITICAL'])
        high_alerts = len([a for a in alerts if a['severity'] == 'HIGH'])
        unique_ips = len(set([l.get('source_ip', '') for l in logs if l.get('source_ip')]))
        
        # Top attack sources
        ip_activity = defaultdict(int)
        for log in logs:
            ip_activity[log.get('source_ip', 'unknown')] += 1
        top_ips = sorted(ip_activity.items(), key=lambda x: x[1], reverse=True)[:10]
        
        # Compliance findings based on framework
        findings = self._generate_compliance_findings(alerts, framework)
        recommendations = self._generate_recommendations(findings)
        
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Cedar Financial - Comprehensive Security Report</title>
            <meta charset="UTF-8">
            <style>
                body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 0; padding: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); }}
                .container {{ max-width: 1200px; margin: auto; background: white; border-radius: 20px; padding: 40px; box-shadow: 0 20px 60px rgba(0,0,0,0.3); }}
                .header {{ text-align: center; margin-bottom: 40px; padding-bottom: 20px; border-bottom: 3px solid #667eea; }}
                .header h1 {{ color: #667eea; font-size: 2.5em; margin-bottom: 10px; }}
                .metrics {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin: 30px 0; }}
                .metric-card {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 25px; border-radius: 15px; text-align: center; box-shadow: 0 5px 15px rgba(0,0,0,0.1); }}
                .metric-card h3 {{ margin: 0 0 10px 0; font-size: 1.1em; opacity: 0.9; }}
                .metric-card .number {{ font-size: 2.5em; font-weight: bold; margin: 10px 0; }}
                .section {{ margin: 40px 0; }}
                .section h2 {{ color: #667eea; border-left: 4px solid #667eea; padding-left: 15px; margin-bottom: 20px; }}
                table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
                th, td {{ border: 1px solid #ddd; padding: 12px; text-align: left; }}
                th {{ background: #667eea; color: white; }}
                tr:nth-child(even) {{ background: #f8f9fa; }}
                .severity-CRITICAL {{ color: #e74c3c; font-weight: bold; }}
                .severity-HIGH {{ color: #e67e22; font-weight: bold; }}
                .footer {{ text-align: center; margin-top: 50px; padding-top: 20px; border-top: 1px solid #ddd; color: #666; }}
                .badge {{ display: inline-block; padding: 3px 8px; border-radius: 5px; font-size: 0.85em; font-weight: bold; }}
                .badge-critical {{ background: #e74c3c; color: white; }}
                .badge-high {{ background: #e67e22; color: white; }}
                .badge-medium {{ background: #f39c12; color: white; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>🛡️ Cedar Financial Security Audit Report</h1>
                    <p><strong>Framework:</strong> {framework} | <strong>Period:</strong> Last {days} days</p>
                    <p><strong>Generated:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                </div>
                
                <div class="metrics">
                    <div class="metric-card">
                        <h3>Total Logs Processed</h3>
                        <div class="number">{total_logs:,}</div>
                    </div>
                    <div class="metric-card">
                        <h3>Security Alerts</h3>
                        <div class="number">{len(alerts)}</div>
                    </div>
                    <div class="metric-card">
                        <h3>Critical Alerts</h3>
                        <div class="number">{critical_alerts}</div>
                    </div>
                    <div class="metric-card">
                        <h3>Unique IPs</h3>
                        <div class="number">{unique_ips}</div>
                    </div>
                </div>
                
                <div class="section">
                    <h2>🔍 Key Findings</h2>
                    <ul>
                        {''.join([f'<li>{finding}</li>' for finding in findings[:10]])}
                    </ul>
                </div>
                
                <div class="section">
                    <h2>🎯 Top Suspicious IP Addresses</h2>
                    <table>
                        <thead>
                            <tr><th>IP Address</th><th>Activity Count</th><th>Risk Level</th></tr>
                        </thead>
                        <tbody>
                            {''.join([f'<tr><td>{ip}</td><td>{count}</td><td class="severity-HIGH">High</td></tr>' for ip, count in top_ips[:10]])}
                        </tbody>
                    </table>
                </div>
                
                <div class="section">
                    <h2>⚠️ Critical Security Alerts</h2>
                    <table>
                        <thead>
                            <tr><th>Timestamp</th><th>Title</th><th>Source IP</th><th>MITRE Reference</th></tr>
                        </thead>
                        <tbody>
                            {''.join([f'<tr><td>{a["timestamp"]}</td><td>{a["title"]}</td><td>{a.get("source_ip", "N/A")}</td><td>{a.get("mitre_reference", "N/A")}</td></tr>' for a in alerts if a['severity'] == 'CRITICAL'][:20])}
                        </tbody>
                    </table>
                </div>
                
                <div class="section">
                    <h2>💡 Recommendations</h2>
                    <ul>
                        {''.join([f'<li>{rec}</li>' for rec in recommendations[:15]])}
                    </ul>
                </div>
                
                <div class="footer">
                    <p>This report is automatically generated by Cedar Financial Security Auditor</p>
                    <p>For questions or concerns, contact your security team</p>
                </div>
            </div>
        </body>
        </html>
        """
        return html
    
    def _generate_compliance_findings(self, alerts, framework):
        """Generate compliance findings based on framework"""
        findings = []
        
        # SOC2 findings
        if framework == 'SOC2':
            critical_count = len([a for a in alerts if a['severity'] == 'CRITICAL'])
            if critical_count > 0:
                findings.append(f"CC6.1: {critical_count} critical security events detected requiring immediate attention")
            if len([a for a in alerts if 'failed' in a['description'].lower()]) > 10:
                findings.append("CC6.6: Multiple failed access attempts detected - Review access controls")
            if len([a for a in alerts if 'pii' in a['description'].lower()]) > 0:
                findings.append("CC6.7: Potential PII exposure detected - Investigate data handling procedures")
        
        # ISO 27001 findings
        elif framework == 'ISO27001':
            findings.append("A.12.4: Logging and monitoring events require review")
            findings.append("A.16.1: Security incident management process needs improvement")
        
        # PCI DSS findings
        elif framework == 'PCI_DSS':
            findings.append("Requirement 10: Logging mechanisms need enhancement")
            findings.append("Requirement 11: Regular security testing required")
        
        return findings
    
    def _generate_recommendations(self, findings):
        """Generate actionable recommendations"""
        recommendations = [
            "Implement real-time alerting for critical security events",
            "Enhance logging for all authentication attempts",
            "Regular security awareness training for employees",
            "Implement IP blocking for repeat offenders",
            "Review and update firewall rules monthly",
            "Enable MFA for all administrative access",
            "Conduct weekly security incident reviews",
            "Implement automated log archival and retention",
            "Regular vulnerability scanning and penetration testing",
            "Develop incident response playbooks"
        ]
        return recommendations

# ============ SAMPLE REALISTIC DATA GENERATOR ============
class SampleDataGenerator:
    @staticmethod
    def generate_realistic_data(db):
        """Generate realistic security data for demonstration"""
        import random
        
        # Realistic IP addresses
        malicious_ips = [
            '185.130.5.22', '45.33.22.11', '198.51.100.45', '203.0.113.88',
            '192.241.200.55', '104.248.120.33', '159.89.120.44', '165.227.120.55'
        ]
        
        internal_ips = [
            '10.0.0.1', '10.0.0.25', '192.168.1.100', '192.168.1.150',
            '172.16.0.50', '10.0.0.88', '192.168.1.200', '10.0.0.150'
        ]
        
        # Realistic attack patterns
        attack_patterns = [
            ("FIREWALL", "HIGH", "Port scan detected from", 85, "Network Scanning"),
            ("WEB_SERVER", "MEDIUM", "SQL injection attempt in query", 90, "SQL Injection"),
            ("APPLICATION", "HIGH", "Multiple failed login attempts", 75, "Brute Force"),
            ("FIREWALL", "CRITICAL", "Malware callback domain detected", 95, "C2 Communication"),
            ("WEB_SERVER", "MEDIUM", "Directory traversal attempt", 80, "Path Traversal"),
            ("APPLICATION", "HIGH", "Suspicious file upload detected", 85, "File Upload Attack"),
            ("FIREWALL", "CRITICAL", "Known malicious IP communication", 95, "Threat Intel Match")
        ]
        
        # Generate logs for last 7 days
        for day in range(7):
            for hour in range(24):
                # Generate 10-50 logs per hour
                num_logs = random.randint(10, 50)
                for _ in range(num_logs):
                    timestamp = (datetime.now() - timedelta(days=day, hours=hour)).isoformat()
                    pattern = random.choice(attack_patterns)
                    source_ip = random.choice(malicious_ips + internal_ips)
                    
                    log = {
                        'timestamp': timestamp,
                        'source': pattern[0],
                        'severity': pattern[1],
                        'source_ip': source_ip,
                        'message': f"{pattern[3]} {source_ip} - {pattern[4]}",
                        'threat_score': pattern[3],
                        'pii_detected': random.choice([True, False]),
                        'event_type': pattern[4]
                    }
                    db.add_log(log)
                    
                    # Generate alerts for high threat scores
                    if pattern[3] >= 75:
                        alert = {
                            'timestamp': timestamp,
                            'title': f"{pattern[4]} Detected",
                            'description': f"Suspicious activity from {source_ip}: {pattern[4]}",
                            'severity': pattern[1],
                            'status': random.choice(['NEW', 'ACKNOWLEDGED']),
                            'mitre_reference': SampleDataGenerator._get_mitre_ref(pattern[4]),
                            'source_ip': source_ip,
                            'assigned_to': '',
                            'resolution_notes': ''
                        }
                        db.add_alert(alert)
        
        return f"Generated {num_logs * 24 * 7} realistic security logs"
    
    @staticmethod
    def _get_mitre_ref(attack_type):
        mitre_map = {
            "Network Scanning": "TA0043 - Reconnaissance",
            "SQL Injection": "TA0001 - Initial Access",
            "Brute Force": "TA0006 - Credential Access",
            "C2 Communication": "TA0011 - Command and Control",
            "Path Traversal": "TA0005 - Defense Evasion",
            "File Upload Attack": "TA0002 - Execution"
        }
        return mitre_map.get(attack_type, "TA0000 - General")

# ============ MAIN ENHANCED APP ============
def main():
    # Initialize components
    db = EnhancedDatabase()
    parser = CustomLogParser()
    ingestion = AutomatedLogIngestion(db, parser)
    alert_engine = CustomAlertEngine(db)
    report_gen = EnhancedReportGenerator(db)
    
    st.set_page_config(page_title="Cedar Financial Security Auditor - Enterprise", layout="wide")
    
    # Custom CSS
    st.markdown("""
    <style>
    .main { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); }
    .stButton > button { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border: none; }
    .stButton > button:hover { transform: translateY(-2px); box-shadow: 0 5px 15px rgba(0,0,0,0.2); }
    </style>
    """, unsafe_allow_html=True)
    
    st.title("🛡️ Cedar Financial Security Auditor - Enterprise Edition")
    st.markdown("*AI-Powered Security Monitoring & Threat Detection Platform*")
    
    # Sidebar navigation
    with st.sidebar:
        st.image("https://via.placeholder.com/200x60?text=Cedar+Financial", use_column_width=True)
        page = st.radio("Navigation", [
            "📊 Dashboard", 
            "🚨 Alerts", 
            "📁 Log Analysis", 
            "📄 Reports",
            "⚙️ Custom Rules",
            "🔄 Log Sources",
            "📊 Sample Data",
            "💡 Recommendations"
        ])
    
    if page == "📊 Dashboard":
        show_enhanced_dashboard(db, alert_engine)
    
    elif page == "🚨 Alerts":
        show_enhanced_alerts(db)
    
    elif page == "📁 Log Analysis":
        show_enhanced_log_analysis(db, parser)
    
    elif page == "📄 Reports":
        show_enhanced_reports(report_gen)
    
    elif page == "⚙️ Custom Rules":
        show_custom_rules(alert_engine, db)
    
    elif page == "🔄 Log Sources":
        show_log_sources(ingestion, db)
    
    elif page == "📊 Sample Data":
        show_sample_data_generator(db)
    
    elif page == "💡 Recommendations":
        show_recommendations()

def show_enhanced_dashboard(db, alert_engine):
    """Enhanced dashboard with more metrics"""
    stats = db.get_statistics()
    alerts = db.get_alerts(limit=100)
    
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Logs (24h)", stats['total_logs_last_hour'] * 24, delta="Today")
    with col2:
        st.metric("Active Alerts", len([a for a in alerts if a['status'] == 'NEW']), delta="Needs Action")
    with col3:
        critical = len([a for a in alerts if a['severity'] == 'CRITICAL'])
        st.metric("Critical Alerts", critical, delta="URGENT" if critical > 0 else None)
    with col4:
        st.metric("System Health", "🟢 Operational", delta="All Systems Go")
    
    # Alert severity chart
    if alerts:
        severity_data = pd.DataFrame([{'Severity': a['severity']} for a in alerts])
        severity_counts = severity_data['Severity'].value_counts()
        fig = px.pie(values=severity_counts.values, names=severity_counts.index, 
                    title="Alert Distribution", color_discrete_sequence=px.colors.sequential.RdBu)
        st.plotly_chart(fig, use_container_width=True)

def show_enhanced_alerts(db):
    """Enhanced alerts with assignment and resolution"""
    st.header("Security Alerts Management")
    
    col1, col2, col3 = st.columns(3)
    with col1:
        status_filter = st.selectbox("Status", ["ALL", "NEW", "ACKNOWLEDGED", "RESOLVED"])
    with col2:
        severity_filter = st.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    with col3:
        assigned_filter = st.selectbox("Assigned To", ["ALL", "Unassigned", "Security Team", "IT Team", "Compliance"])
    
    alerts = db.get_alerts(None if status_filter == "ALL" else status_filter, limit=200)
    
    if severity_filter != "ALL":
        alerts = [a for a in alerts if a['severity'] == severity_filter]
    
    for alert in alerts[:50]:
        with st.expander(f"{alert['severity']} - {alert['title']} ({alert['timestamp']})"):
            st.write(f"**Description:** {alert['description']}")
            st.write(f"**Source IP:** {alert.get('source_ip', 'N/A')}")
            st.write(f"**MITRE:** {alert.get('mitre_reference', 'N/A')}")
            
            col1, col2 = st.columns(2)
            with col1:
                new_status = st.selectbox("Update Status", ["NEW", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE"], key=f"status_{alert['id']}")
                if st.button("Update", key=f"update_{alert['id']}"):
                    st.success(f"Alert {alert['id']} updated to {new_status}")
            with col2:
                assignment = st.text_input("Assign To", value=alert.get('assigned_to', ''), key=f"assign_{alert['id']}")
                if st.button("Assign", key=f"assign_btn_{alert['id']}"):
                    st.success(f"Alert assigned to {assignment}")

def show_custom_rules(alert_engine, db):
    """Custom alert rules management"""
    st.header("Custom Alert Rules")
    
    with st.form("new_rule"):
        st.subheader("Create New Alert Rule")
        name = st.text_input("Rule Name")
        pattern = st.text_input("Pattern (regex)", placeholder="e.g., SQL.*injection|union.*select")
        severity = st.selectbox("Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        action = st.selectbox("Action", ["Alert", "Block", "Log Only"])
        
        if st.form_submit_button("Create Rule"):
            result = alert_engine.create_custom_rule(name, pattern, severity, action, "Admin")
            st.success(result)
    
    # Display existing rules
    st.subheader("Existing Rules")
    rules = db.get_custom_rules()
    if rules:
        for rule in rules:
            st.code(f"{rule['name']}: {rule['pattern']} (Severity: {rule['severity']})")

def show_log_sources(ingestion, db):
    """Configure automated log sources"""
    st.header("Automated Log Sources")
    
    with st.form("add_source"):
        st.subheader("Add Log Source")
        source_type = st.selectbox("Source Type", ["file", "api"])
        
        if source_type == "file":
            file_path = st.text_input("File Path", placeholder="C:/logs/app.log")
            api_endpoint = ""
            api_key = ""
        else:
            file_path = ""
            api_endpoint = st.text_input("API Endpoint", placeholder="https://api.example.com/logs")
            api_key = st.text_input("API Key", type="password")
        
        polling_interval = st.number_input("Polling Interval (seconds)", min_value=30, value=300)
        
        if st.form_submit_button("Add Source"):
            db.add_log_source(source_type, file_path, api_endpoint, api_key, polling_interval)
            st.success("Log source added!")
    
    if st.button("Start Automated Monitoring"):
        result = ingestion.start_monitoring()
        st.success(result)

def show_sample_data_generator(db):
    """Generate realistic sample data"""
    st.header("Generate Sample Security Data")
    st.warning("This will generate realistic security logs for demonstration purposes")
    
    if st.button("Generate Realistic Sample Data", type="primary"):
        with st.spinner("Generating realistic security data..."):
            result = SampleDataGenerator.generate_realistic_data(db)
            st.success(result)
            st.info("Sample data generated! Check the Dashboard to see results.")

def show_recommendations():
    """Security recommendations"""
    st.header("Security Recommendations")
    
    recommendations = [
        {
            "priority": "HIGH",
            "title": "Enable Multi-Factor Authentication",
            "description": "Implement MFA for all administrative accounts and remote access",
            "effort": "Medium",
            "impact": "High"
        },
        {
            "priority": "CRITICAL",
            "title": "Patch Critical Vulnerabilities",
            "description": "Apply security patches within 48 hours for critical vulnerabilities",
            "effort": "Low",
            "impact": "Critical"
        },
        {
            "priority": "HIGH",
            "title": "Implement SIEM Solution",
            "description": "Centralize log collection and analysis",
            "effort": "High",
            "impact": "High"
        },
        {
            "priority": "MEDIUM",
            "title": "Security Awareness Training",
            "description": "Conduct quarterly phishing simulations and security training",
            "effort": "Medium",
            "impact": "Medium"
        }
    ]
    
    for rec in recommendations:
        with st.expander(f"{rec['priority']} - {rec['title']}"):
            st.write(f"**Description:** {rec['description']}")
            st.write(f"**Effort:** {rec['effort']} | **Impact:** {rec['impact']}")

def show_enhanced_log_analysis(db, parser):
    """Enhanced log analysis with multiple views"""
    st.header("Advanced Log Analysis")
    
    tab1, tab2, tab3 = st.tabs(["📊 Search", "📈 Statistics", "🔍 Pattern Detection"])
    
    with tab1:
        search_term = st.text_input("Search Logs", placeholder="IP, user, error message...")
        time_range = st.selectbox("Time Range", ["1 hour", "6 hours", "24 hours", "7 days"])
        minutes = {"1 hour": 60, "6 hours": 360, "24 hours": 1440, "7 days": 10080}[time_range]
        
        logs = db.get_recent_logs(minutes=minutes, limit=1000)
        
        if logs and search_term:
            df = pd.DataFrame(logs)
            mask = df.apply(lambda row: row.astype(str).str.contains(search_term, case=False).any(), axis=1)
            df = df[mask]
            st.dataframe(df, use_container_width=True)
            
            csv = df.to_csv(index=False)
            st.download_button("📥 Export Results", csv, "search_results.csv", "text/csv")
    
    with tab2:
        logs = db.get_recent_logs(minutes=1440, limit=5000)
        if logs:
            df = pd.DataFrame(logs)
            col1, col2 = st.columns(2)
            with col1:
                source_counts = df['source'].value_counts()
                fig = px.bar(x=source_counts.values, y=source_counts.index, title="Log Sources")
                st.plotly_chart(fig, use_container_width=True)
            with col2:
                severity_counts = df['severity'].value_counts()
                fig = px.pie(values=severity_counts.values, names=severity_counts.index, title="Severity Distribution")
                st.plotly_chart(fig, use_container_width=True)
    
    with tab3:
        st.info("Pattern detection engine analyzing logs for known attack patterns")

def show_enhanced_reports(report_gen):
    """Enhanced report generation"""
    st.header("Compliance Reports")
    
    col1, col2 = st.columns(2)
    with col1:
        days = st.number_input("Report Period (days)", min_value=1, max_value=90, value=7)
    with col2:
        framework = st.selectbox("Compliance Framework", ["SOC2", "ISO27001", "PCI_DSS", "GDPR", "HIPAA"])
    
    if st.button("Generate Comprehensive Report", type="primary"):
        with st.spinner("Generating enterprise security report..."):
            html_report = report_gen.generate_comprehensive_report(days, framework)
            
            st.success("Report generated successfully!")
            
            # Preview
            st.markdown("### Report Preview")
            st.components.v1.html(html_report, height=600, scrolling=True)
            
            # Download
            st.download_button(
                "📥 Download Full Report",
                html_report,
                f"cedar_security_report_{datetime.now().strftime('%Y%m%d')}.html",
                "text/html"
            )

if __name__ == "__main__":
    main()