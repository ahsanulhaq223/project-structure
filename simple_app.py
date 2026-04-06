import streamlit as st
import pandas as pd
import sqlite3
from datetime import datetime, timedelta
import re
from collections import defaultdict
import plotly.express as px

# ============ DATABASE SETUP ============
def init_db():
    conn = sqlite3.connect('cedar_security.db')
    c = conn.cursor()
    
    c.execute('''CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        source TEXT,
        severity TEXT,
        source_ip TEXT,
        message TEXT,
        threat_score REAL
    )''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        severity TEXT,
        title TEXT,
        description TEXT,
        status TEXT
    )''')
    
    conn.commit()
    conn.close()

def add_log(timestamp, source, severity, source_ip, message):
    conn = sqlite3.connect('cedar_security.db')
    c = conn.cursor()
    c.execute("INSERT INTO logs (timestamp, source, severity, source_ip, message) VALUES (?, ?, ?, ?, ?)",
              (timestamp, source, severity, source_ip, message))
    conn.commit()
    conn.close()

def add_alert(severity, title, description):
    conn = sqlite3.connect('cedar_security.db')
    c = conn.cursor()
    c.execute("INSERT INTO alerts (timestamp, severity, title, description, status) VALUES (?, ?, ?, ?, ?)",
              (datetime.now().isoformat(), severity, title, description, "NEW"))
    conn.commit()
    conn.close()

def get_stats():
    conn = sqlite3.connect('cedar_security.db')
    c = conn.cursor()
    
    c.execute("SELECT COUNT(*) FROM logs WHERE timestamp > datetime('now', '-1 hour')")
    logs_last_hour = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM alerts WHERE severity='CRITICAL' AND status='NEW'")
    critical_alerts = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM alerts WHERE severity='HIGH' AND status='NEW'")
    high_alerts = c.fetchone()[0]
    
    c.execute("SELECT COUNT(DISTINCT source_ip) FROM logs WHERE timestamp > datetime('now', '-1 hour')")
    unique_ips = c.fetchone()[0]
    
    conn.close()
    
    return {
        "logs_last_hour": logs_last_hour,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "unique_ips": unique_ips
    }

def get_recent_alerts():
    conn = sqlite3.connect('cedar_security.db')
    c = conn.cursor()
    c.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 50")
    alerts = c.fetchall()
    conn.close()
    
    return [{"id": a[0], "timestamp": a[1], "severity": a[2], "title": a[3], "description": a[4], "status": a[5]} for a in alerts]

def get_recent_logs(limit=100):
    conn = sqlite3.connect('cedar_security.db')
    c = conn.cursor()
    c.execute("SELECT timestamp, source, severity, source_ip, message FROM logs ORDER BY timestamp DESC LIMIT ?", (limit,))
    logs = c.fetchall()
    conn.close()
    
    return [{"timestamp": l[0], "source": l[1], "severity": l[2], "source_ip": l[3], "message": l[4]} for l in logs]

def acknowledge_alert(alert_id):
    conn = sqlite3.connect('cedar_security.db')
    c = conn.cursor()
    c.execute("UPDATE alerts SET status='ACKNOWLEDGED' WHERE id=?", (alert_id,))
    conn.commit()
    conn.close()

# ============ SECURITY ANALYZER ============
def analyze_log_for_threats(log_message, source_ip):
    """Simple threat detection"""
    alerts = []
    message_lower = log_message.lower()
    
    # Check for failed logins
    if "fail" in message_lower and "login" in message_lower:
        alerts.append(("HIGH", f"Failed Login Attempt from {source_ip}", 
                      f"Failed login attempt detected: {log_message[:100]}"))
    
    # Check for SQL injection
    sql_patterns = ['select', 'insert', 'update', 'delete', 'drop', 'union', '--', ';']
    if any(pattern in message_lower for pattern in sql_patterns):
        alerts.append(("CRITICAL", "SQL Injection Attempt Detected", 
                      f"Suspicious SQL pattern: {log_message[:100]}"))
    
    # Check for path traversal
    if "../" in log_message or "..\\" in log_message or "%2e%2e" in message_lower:
        alerts.append(("CRITICAL", "Path Traversal Attempt", 
                      f"Directory traversal detected: {log_message[:100]}"))
    
    # Check for XSS
    if "<script" in message_lower or "javascript:" in message_lower:
        alerts.append(("HIGH", "XSS Attempt Detected", 
                      f"Cross-site scripting attempt: {log_message[:100]}"))
    
    # Check for command injection
    if ";" in message_lower and any(cmd in message_lower for cmd in ['ls', 'cat', 'dir', 'id', 'whoami']):
        alerts.append(("CRITICAL", "Command Injection Attempt", 
                      f"Potential command injection: {log_message[:100]}"))
    
    return alerts

# ============ SAMPLE DATA GENERATION ============
def generate_sample_data():
    """Generate sample logs for testing"""
    sample_logs = [
        ("2024-01-20 10:30:45", "firewall", "WARN", "192.168.1.100", "Denied TCP traffic from 192.168.1.100 to 10.0.0.5"),
        ("2024-01-20 10:30:46", "firewall", "WARN", "192.168.1.100", "Denied TCP traffic from 192.168.1.100 to 10.0.0.5"),
        ("2024-01-20 10:30:47", "firewall", "WARN", "192.168.1.100", "Denied TCP traffic from 192.168.1.100 to 10.0.0.5"),
        ("2024-01-20 10:30:48", "web_server", "ERROR", "45.33.22.11", "GET /users?id=1 OR 1=1--"),
        ("2024-01-20 10:30:49", "application", "ERROR", "203.0.113.5", "Failed login attempt for user admin"),
        ("2024-01-20 10:30:50", "application", "ERROR", "203.0.113.5", "Failed login attempt for user admin"),
        ("2024-01-20 10:30:51", "application", "ERROR", "203.0.113.5", "Failed login attempt for user admin"),
        ("2024-01-20 10:30:52", "web_server", "ERROR", "198.51.100.7", "GET /admin/../../etc/passwd"),
        ("2024-01-20 10:30:53", "web_server", "ERROR", "198.51.100.7", "<script>alert('XSS')</script>"),
        ("2024-01-20 10:30:54", "application", "INFO", "192.168.1.50", "Normal transaction processed"),
    ]
    
    for log in sample_logs:
        add_log(log[0], log[1], log[2], log[3], log[4])
        
        # Analyze for threats
        threats = analyze_log_for_threats(log[4], log[3])
        for threat in threats:
            add_alert(threat[0], threat[1], threat[2])

# ============ STREAMLIT UI ============
def main():
    st.set_page_config(page_title="Cedar Financial Security Auditor", layout="wide")
    
    # Initialize database
    init_db()
    
    # Check if we need sample data
    conn = sqlite3.connect('cedar_security.db')
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM logs")
    log_count = c.fetchone()[0]
    conn.close()
    
    if log_count == 0:
        generate_sample_data()
        st.success("✅ Sample data loaded for demonstration!")
    
    # Sidebar
    with st.sidebar:
        st.title("🛡️ Cedar Financial")
        st.markdown("### Security Auditor")
        st.markdown("---")
        
        page = st.radio("Navigation", ["Dashboard", "Alerts", "Logs", "Upload & Analyze"])
        
        st.markdown("---")
        st.caption(f"System Active")
        st.caption(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Dashboard Page
    if page == "Dashboard":
        st.title("📊 Security Dashboard")
        st.markdown("*Real-time security monitoring for Cedar Financial*")
        
        # Get stats
        stats = get_stats()
        
        # Metrics row
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("Logs (Last Hour)", stats['logs_last_hour'])
        with col2:
            st.metric("Critical Alerts", stats['critical_alerts'], delta="URGENT" if stats['critical_alerts'] > 0 else None)
        with col3:
            st.metric("High Alerts", stats['high_alerts'])
        with col4:
            st.metric("Unique IPs", stats['unique_ips'])
        
        st.markdown("---")
        
        # Alert distribution chart
        alerts = get_recent_alerts()
        if alerts:
            alert_df = pd.DataFrame(alerts)
            severity_counts = alert_df['severity'].value_counts()
            
            col1, col2 = st.columns(2)
            with col1:
                fig = px.pie(values=severity_counts.values, names=severity_counts.index, 
                           title="Alert Distribution", color_discrete_sequence=['#e74c3c', '#e67e22', '#f39c12', '#3498db'])
                st.plotly_chart(fig, use_container_width=True)
            
            with col2:
                # Top IPs
                logs = get_recent_logs(200)
                if logs:
                    log_df = pd.DataFrame(logs)
                    top_ips = log_df['source_ip'].value_counts().head(5)
                    fig = px.bar(x=top_ips.values, y=top_ips.index, orientation='h',
                               title="Top Suspicious IPs", color_discrete_sequence=['#3498db'])
                    st.plotly_chart(fig, use_container_width=True)
        
        # Recent critical alerts
        st.markdown("---")
        st.subheader("🚨 Recent Critical Alerts")
        
        critical_alerts = [a for a in alerts if a['severity'] == 'CRITICAL'][:5]
        if critical_alerts:
            for alert in critical_alerts:
                with st.expander(f"🔴 {alert['title']} - {alert['timestamp']}"):
                    st.write(alert['description'])
                    if st.button(f"Acknowledge", key=f"ack_{alert['id']}"):
                        acknowledge_alert(alert['id'])
                        st.success("Alert acknowledged")
                        st.rerun()
        else:
            st.success("✅ No critical alerts at this time")
        
        # Recent activity chart
        st.markdown("---")
        st.subheader("📈 Recent Activity")
        logs = get_recent_logs(100)
        if logs:
            log_df = pd.DataFrame(logs)
            log_df['timestamp'] = pd.to_datetime(log_df['timestamp'])
            hourly_logs = log_df.set_index('timestamp').resample('1H').size()
            
            fig = px.line(x=hourly_logs.index, y=hourly_logs.values, 
                         title="Log Volume Over Time", 
                         labels={'x': 'Time', 'y': 'Number of Logs'})
            st.plotly_chart(fig, use_container_width=True)
    
    # Alerts Page
    elif page == "Alerts":
        st.title("🚨 Security Alerts Management")
        
        # Filters
        col1, col2 = st.columns(2)
        with col1:
            severity_filter = st.selectbox("Filter by Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with col2:
            status_filter = st.selectbox("Filter by Status", ["ALL", "NEW", "ACKNOWLEDGED", "RESOLVED"])
        
        alerts = get_recent_alerts()
        
        # Apply filters
        if severity_filter != "ALL":
            alerts = [a for a in alerts if a['severity'] == severity_filter]
        if status_filter != "ALL":
            alerts = [a for a in alerts if a['status'] == status_filter]
        
        if alerts:
            for alert in alerts:
                if alert['severity'] == 'CRITICAL':
                    st.error(f"**🔴 {alert['title']}**")
                    st.write(f"*Time:* {alert['timestamp']}")
                    st.write(f"*Description:* {alert['description']}")
                    st.write(f"*Status:* {alert['status']}")
                    if alert['status'] == 'NEW':
                        if st.button(f"Acknowledge Alert #{alert['id']}", key=f"ack_btn_{alert['id']}"):
                            acknowledge_alert(alert['id'])
                            st.success("Alert acknowledged")
                            st.rerun()
                    st.markdown("---")
                    
                elif alert['severity'] == 'HIGH':
                    st.warning(f"**🟠 {alert['title']}**")
                    st.write(f"*Time:* {alert['timestamp']}")
                    st.write(f"*Description:* {alert['description']}")
                    st.write(f"*Status:* {alert['status']}")
                    st.markdown("---")
                    
                else:
                    st.info(f"**🟡 {alert['title']}**")
                    st.write(f"*Time:* {alert['timestamp']}")
                    st.write(f"*Description:* {alert['description']}")
                    st.markdown("---")
        else:
            st.info("No alerts found matching your criteria")
    
    # Logs Page
    elif page == "Logs":
        st.title("📜 Security Log Explorer")
        
        # Search
        search_term = st.text_input("🔍 Search Logs", placeholder="Enter IP, keyword, or transaction ID...")
        
        logs = get_recent_logs(500)
        
        if logs:
            df = pd.DataFrame(logs)
            
            # Apply search
            if search_term:
                mask = df.apply(lambda row: row.astype(str).str.contains(search_term, case=False).any(), axis=1)
                df = df[mask]
                st.info(f"Found {len(df)} matching logs")
            
            # Display
            st.dataframe(df, use_container_width=True, height=400)
            
            # Export
            csv = df.to_csv(index=False)
            st.download_button("📥 Export to CSV", csv, "security_logs.csv", "text/csv")
        else:
            st.info("No logs found")
    
    # Upload Page
    elif page == "Upload & Analyze":
        st.title("📤 Upload Log Files for Analysis")
        
        uploaded_file = st.file_uploader("Choose a log file", type=['txt', 'log', 'csv'])
        
        if uploaded_file is not None:
            st.info(f"File: {uploaded_file.name}")
            
            if st.button("🚀 Analyze Logs", type="primary"):
                content = uploaded_file.read().decode('utf-8')
                lines = content.split('\n')
                
                progress_bar = st.progress(0)
                status_text = st.empty()
                alert_count = 0
                parsed_count = 0
                
                for i, line in enumerate(lines):
                    if line.strip():
                        timestamp = datetime.now().isoformat()
                        source = "uploaded"
                        severity = "INFO"
                        source_ip = "unknown"
                        
                        # Try to extract IP
                        ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line)
                        if ip_match:
                            source_ip = ip_match.group()
                        
                        # Check severity
                        if any(word in line.lower() for word in ['error', 'fail', 'denied', 'block']):
                            severity = "ERROR"
                        elif any(word in line.lower() for word in ['warn', 'warning']):
                            severity = "WARN"
                        
                        # Add to database
                        add_log(timestamp, source, severity, source_ip, line[:500])
                        parsed_count += 1
                        
                        # Analyze for threats
                        threats = analyze_log_for_threats(line, source_ip)
                        for threat in threats:
                            add_alert(threat[0], threat[1], threat[2])
                            alert_count += 1
                    
                    progress_bar.progress((i + 1) / len(lines))
                    status_text.text(f"Processed {i+1}/{len(lines)} lines...")
                
                progress_bar.empty()
                status_text.empty()
                
                st.success(f"✅ Analysis complete!")
                
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Lines Processed", parsed_count)
                with col2:
                    st.metric("Alerts Generated", alert_count)
                
                if alert_count > 0:
                    st.warning(f"⚠️ {alert_count} security threats detected! Go to Alerts page to review.")
                    
                    if st.button("View Alerts Now"):
                        st.session_state.page = "Alerts"
                        st.rerun()

if __name__ == "__main__":
    main()