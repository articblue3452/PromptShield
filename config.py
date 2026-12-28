
import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from the project root.
BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")

# Read the audit key.
audit_key_hex = os.getenv("PROMPTSHIELD_AUDIT_KEY")

if not audit_key_hex:
    raise RuntimeError("PROMPTSHIELD_AUDIT_KEY is missing.")

try:
    AUDIT_SECRET_KEY = bytes.fromhex(audit_key_hex)
except ValueError as error:
    raise RuntimeError("Audit key must be valid hexadecimal.") from error

if len(AUDIT_SECRET_KEY) < 32:
    raise RuntimeError("Audit key must contain at least 32 bytes.")
