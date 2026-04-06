import os
from pathlib import Path
from dotenv import load_dotenv
try:
    load_dotenv()
except UnicodeDecodeError:
    # If UTF-8 fails, try with different encoding
    import codecs
    import os
    from pathlib import Path
    
    env_path = Path(".env")
    if env_path.exists():
        with codecs.open(env_path, 'r', encoding='utf-16') as f:
            for line in f:
                if '=' in line:
                    key, value = line.strip().split('=', 1)
                    os.environ[key] = value

class Config:
    # Paths
    BASE_DIR = Path(__file__).resolve().parent
    DATA_DIR = BASE_DIR / "data"
    LOGS_DIR = DATA_DIR / "logs"
    REPORTS_DIR = DATA_DIR / "reports"
    
    # Create directories
    for dir_path in [DATA_DIR, LOGS_DIR, REPORTS_DIR]:
        dir_path.mkdir(parents=True, exist_ok=True)
    
    # Database
    DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR}/cedar_security.db")
    
    # Security thresholds
    FAILED_LOGIN_THRESHOLD = int(os.getenv("FAILED_LOGIN_THRESHOLD", "5"))
    FAILED_LOGIN_WINDOW = int(os.getenv("FAILED_LOGIN_WINDOW", "15"))  # minutes
    PORT_SCAN_THRESHOLD = int(os.getenv("PORT_SCAN_THRESHOLD", "20"))
    TRAFFIC_SPIKE_FACTOR = float(os.getenv("TRAFFIC_SPIKE_FACTOR", "3.0"))
    
    # API settings
    API_HOST = os.getenv("API_HOST", "0.0.0.0")
    API_PORT = int(os.getenv("API_PORT", "8000"))
    
    # Cedar Financial specific patterns
    SENSITIVE_PATTERNS = {
        "credit_card": r'\b(?:\d{4}[- ]?){3}\d{4}\b',
        "ssn": r'\b\d{3}-\d{2}-\d{4}\b',
        "account_number": r'ACC\d{10,12}',
        "routing_number": r'\b\d{9}\b'
    }
    
    # Threat rules
    SUSPICIOUS_COUNTRIES = ['RU', 'KP', 'IR', 'CN']  # Example - customize
    SUSPICIOUS_USER_AGENTS = ['curl', 'wget', 'python-requests', 'nikto', 'nmap']

config = Config()