import shutil
import subprocess
from config import TShARK

def executable():
    path = shutil.which(TShARK)
    if not path:
        raise RuntimeError(
            "TShark was not found. Install Wireshark/TShark and ensure `tshark` is on PATH, "
            "or set HTTPSCOPE_TSHARK to its full executable path."
        )
    return path

def run(args, timeout=180):
    cmd = [executable(), *map(str, args)]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"TShark timed out after {timeout} seconds.") from exc

def interfaces():
    result = run(["-D"], timeout=15)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Unable to list capture interfaces.")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]

def version():
    result = run(["--version"], timeout=15)
    return result.stdout.splitlines()[0] if result.stdout else "TShark version unavailable"
