import sqlite3
from datetime import datetime

# Connect to database
conn = sqlite3.connect('security_audit.db')
cursor = conn.cursor()

# Insert sample company data
company_logs = [
    ('2026-04-06 09:00:00', 'FIREWALL', 'HIGH', '10.0.0.1', 'Multiple failed RDP attempts from 185.130.5.1', 85, True),
    ('2026-04-06 09:15:23', 'WEB_SERVER', 'MEDIUM', '192.168.1.50', 'Suspicious GET request to /wp-admin', 60, False),
    ('2026-04-06 09:30:45', 'APPLICATION', 'CRITICAL', '10.0.0.100', 'Credit card number pattern detected: 4111-1111-1111-1111', 95, True),
]

cursor.executemany('''
    INSERT INTO logs (timestamp, source, severity, source_ip, message, threat_score, pii_detected)
    VALUES (?, ?, ?, ?, ?, ?, ?)
''', company_logs)

conn.commit()
conn.close()
print('Company data imported successfully!')
