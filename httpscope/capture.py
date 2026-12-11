import subprocess
from pathlib import Path
from datetime import datetime
from httpscope.tshark import executable, interfaces

def start_capture(interface_line: str, output: Path):
    # TShark accepts the interface identifier before the first period in `tshark -D` output.
    interface_id = interface_line.split(".", 1)[0].strip()
    if not interface_id:
        raise ValueError("Invalid capture interface.")
    output.parent.mkdir(parents=True, exist_ok=True)
    cmd = [executable(), "-i", interface_id, "-w", str(output), "-F", "pcapng"]
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

def new_capture_path(directory: Path):
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return directory / f"httpscope_capture_{stamp}.pcapng"
