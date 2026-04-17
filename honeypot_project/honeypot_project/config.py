import os

# Project root directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Data directories
LOGS_DIR = os.path.join(BASE_DIR, "logs")
DATA_DIR = os.path.join(BASE_DIR, "data")
MODELS_DIR = os.path.join(BASE_DIR, "models")

# Ensure directories exist
os.makedirs(LOGS_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(MODELS_DIR, exist_ok=True)

# Cowrie log file path
COWRIE_LOG_PATH = r"\\wsl$\Ubuntu\home\cowrie\cowrie\var\log\cowrie\cowrie.json"

# ML Model settings
MODEL_PATH = os.path.join(MODELS_DIR, "isolation_forest.pkl")
CONTAMINATION_RATE = 0.05  # The anticipated percentage of attacks among all sessions

# Report settings
REPORT_PATH = os.path.join(DATA_DIR, "attack_report.png")
HTML_REPORT_PATH = os.path.join(DATA_DIR, "detailed_report.html")
