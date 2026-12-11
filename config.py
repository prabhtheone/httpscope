from pathlib import Path
import os
BASE_DIR = Path(__file__).resolve().parent
CAPTURE_DIR = BASE_DIR / "captures"
MODEL_DIR = BASE_DIR / "models"
MAX_UPLOAD_MB = int(os.getenv("HTTPSCOPE_MAX_UPLOAD_MB", "100"))
TShARK = os.getenv("HTTPSCOPE_TSHARK", "tshark")
CAPTURE_DIR.mkdir(exist_ok=True)
MODEL_DIR.mkdir(exist_ok=True)
BASELINE_PATH = MODEL_DIR / "httpscope_baseline.joblib"
