from sqlalchemy import create_engine, Column, Integer, String, DateTime, Float, Boolean, Text, Index, func
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from datetime import datetime, timedelta
from typing import List, Dict, Optional
import json

from config import config

Base = declarative_base()

class LogEntry(Base):
    __tablename__ = "log_entries"
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, nullable=False, default=datetime.utcnow)
    source = Column(String(50), index=True)
    severity = Column(String(20), index=True)
    source_ip = Column(String(45), index=True)
    destination_ip = Column(String(45))
    source_port = Column(Integer)
    destination_port = Column(Integer)
    protocol = Column(String(10))
    message = Column(Text)
    raw_log = Column(Text)
    parsed_data = Column(Text)  # JSON string
    transaction_id = Column(String(100), index=True)
    account_number = Column(String(50))
    amount = Column(Float)
    username = Column(String(100))
    user_agent = Column(String(500))
    pii_detected = Column(Boolean, default=False)
    requires_review = Column(Boolean, default=False)
    threat_score = Column(Float, default=0.0)
    
    __table_args__ = (
        Index('idx_timestamp_source', 'timestamp', 'source'),
        Index('idx_ip_time', 'source_ip', 'timestamp'),
    )

class Alert(Base):
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    severity = Column(String(20), index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    title = Column(String(200))
    description = Column(Text)
    mitre_tactic = Column(String(100))
    mitre_technique = Column(String(100))
    affected_assets = Column(String(500))
    recommended_action = Column(Text)
    status = Column(String(20), default="NEW", index=True)  # NEW, ACKNOWLEDGED, RESOLVED, FALSE_POSITIVE
    assigned_to = Column(String(100))
    resolution_notes = Column(Text)
    source_ip = Column(String(45))
    correlation_id = Column(String(100))

class SecurityEvent(Base):
    __tablename__ = "security_events"
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    event_type = Column(String(50), index=True)  # brute_force, port_scan, injection, data_leak
    severity = Column(String(20))
    source_ip = Column(String(45))
    destination_ip = Column(String(45))
    details = Column(Text)
    log_ids = Column(Text)  # Comma-separated IDs
    processed = Column(Boolean, default=False)

class Database:
    def __init__(self):
        self.engine = create_engine(config.DATABASE_URL, echo=False)
        Base.metadata.create_all(self.engine)
        self.SessionLocal = sessionmaker(bind=self.engine)
    
    def get_session(self) -> Session:
        return self.SessionLocal()
    
    def add_log(self, log_data: Dict) -> int:
        """Add a single log entry"""
        session = self.get_session()
        try:
            log = LogEntry(**log_data)
            session.add(log)
            session.commit()
            return log.id
        finally:
            session.close()
    
    def add_logs_batch(self, logs_data: List[Dict]) -> List[int]:
        """Add multiple logs efficiently"""
        session = self.get_session()
        try:
            logs = [LogEntry(**data) for data in logs_data]
            session.add_all(logs)
            session.commit()
            return [log.id for log in logs]
        finally:
            session.close()
    
    def add_alert(self, alert_data: Dict) -> int:
        """Add a security alert"""
        session = self.get_session()
        try:
            alert = Alert(**alert_data)
            session.add(alert)
            session.commit()
            return alert.id
        finally:
            session.close()
    
    def get_alerts(self, status: Optional[str] = None, limit: int = 100) -> List[Dict]:
        """Get alerts with optional filtering"""
        session = self.get_session()
        try:
            query = session.query(Alert)
            if status:
                query = query.filter(Alert.status == status)
            alerts = query.order_by(Alert.timestamp.desc()).limit(limit).all()
            return [self._alert_to_dict(a) for a in alerts]
        finally:
            session.close()
    
    def get_recent_logs(self, minutes: int = 60, limit: int = 1000) -> List[Dict]:
        """Get logs from last N minutes"""
        session = self.get_session()
        try:
            cutoff = datetime.utcnow() - timedelta(minutes=minutes)
            logs = session.query(LogEntry).filter(
                LogEntry.timestamp >= cutoff
            ).order_by(LogEntry.timestamp.desc()).limit(limit).all()
            return [self._log_to_dict(l) for l in logs]
        finally:
            session.close()
    
    def get_statistics(self) -> Dict:
        """Get dashboard statistics"""
        session = self.get_session()
        try:
            now = datetime.utcnow()
            hour_ago = now - timedelta(hours=1)
            day_ago = now - timedelta(days=1)
            
            stats = {
                "total_logs_last_hour": session.query(LogEntry).filter(LogEntry.timestamp >= hour_ago).count(),
                "total_logs_last_day": session.query(LogEntry).filter(LogEntry.timestamp >= day_ago).count(),
                "critical_alerts": session.query(Alert).filter(Alert.severity == "CRITICAL", Alert.status == "NEW").count(),
                "high_alerts": session.query(Alert).filter(Alert.severity == "HIGH", Alert.status == "NEW").count(),
                "unique_ips_last_hour": session.query(LogEntry.source_ip).filter(LogEntry.timestamp >= hour_ago).distinct().count(),
                "pii_incidents": session.query(LogEntry).filter(LogEntry.pii_detected == True, LogEntry.timestamp >= day_ago).count(),
            }
            return stats
        finally:
            session.close()
    
    def _log_to_dict(self, log: LogEntry) -> Dict:
        return {
            "id": log.id,
            "timestamp": log.timestamp.isoformat(),
            "source": log.source,
            "severity": log.severity,
            "source_ip": log.source_ip,
            "destination_ip": log.destination_ip,
            "message": log.message[:200],
            "transaction_id": log.transaction_id,
            "threat_score": log.threat_score
        }
    
    def _alert_to_dict(self, alert: Alert) -> Dict:
        return {
            "id": alert.id,
            "timestamp": alert.timestamp.isoformat(),
            "severity": alert.severity,
            "title": alert.title,
            "description": alert.description[:200],
            "status": alert.status,
            "mitre_reference": f"{alert.mitre_tactic}/{alert.mitre_technique}"
        }

# Singleton instance
db = Database()