
import argparse
import ipaddress
import json
import os
import re
import signal
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from config import BASE_DIR, CAPTURE_DIR, MODEL_DIR
from httpscope.tshark import executable
from httpscope.parser import parse_capture
from httpscope.assessment import assess
from httpscope.ml import analyze
from httpscope.report import pdf_report

MONITOR_DIR = BASE_DIR / "reports" / "monitoring"
LIVE_DIR = CAPTURE_DIR / "live"
REPORT_DIR = MONITOR_DIR / "reports"
DB_PATH = MONITOR_DIR / "monitoring.sqlite3"
PID_PATH = MONITOR_DIR / "monitor.pid"
LOG_PATH = MONITOR_DIR / "monitor.log"

for directory in (MONITOR_DIR, LIVE_DIR, REPORT_DIR):
    directory.mkdir(parents=True, exist_ok=True)

STOP = False


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def log(message):
    line = f"[{now_iso()}] {message}"
    print(line, flush=True)
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def database():
    connection = sqlite3.connect(DB_PATH, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS windows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL,
            capture_file TEXT NOT NULL,
            packet_count INTEGER NOT NULL,
            flow_count INTEGER NOT NULL,
            risk_score INTEGER,
            posture TEXT,
            ml_status TEXT,
            anomaly_count INTEGER,
            result_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            window_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            evidence TEXT,
            FOREIGN KEY(window_id) REFERENCES windows(id)
        );
    """)
    connection.commit()
    return connection


def interface_addresses(interface):
    """Return assigned IPv4 and non-loopback IPv6 addresses."""
    addresses = set()

    try:
        result = subprocess.run(
            ["ipconfig", "getifaddr", interface],
            capture_output=True, text=True, timeout=5
        )
        candidate = result.stdout.strip()
        if candidate:
            addresses.add(str(ipaddress.ip_address(candidate)))
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    try:
        result = subprocess.run(
            ["ifconfig", interface],
            capture_output=True, text=True, timeout=5
        )
        for candidate in re.findall(
            r"\binet6\s+([0-9a-fA-F:]+)", result.stdout
        ):
            try:
                address = ipaddress.ip_address(candidate.split("%")[0])
                if not address.is_loopback and not address.is_unspecified:
                    addresses.add(str(address))
            except ValueError:
                continue
    except (OSError, subprocess.SubprocessError):
        pass

    return sorted(addresses)


def capture_filter(addresses):
    if not addresses:
        raise RuntimeError(
            "No assigned IP address found. Refusing to capture unfiltered traffic."
        )
    return " or ".join(f"host {address}" for address in addresses)


def save_json(path, data):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(data, indent=2, default=str),
        encoding="utf-8"
    )
    temporary.replace(path)


def prune(directory, pattern, keep):
    files = sorted(
        directory.glob(pattern),
        key=lambda item: item.stat().st_mtime,
        reverse=True
    )
    for old_file in files[keep:]:
        try:
            old_file.unlink()
        except OSError as exc:
            log(f"Retention cleanup skipped {old_file.name}: {exc}")


def process_capture(path, started_at):
    log(f"Analyzing capture: {path.name}")
    parsed = parse_capture(path)
    assessment = assess(parsed)
    ml_result = analyze(parsed["flows"])

    result = {
        "filename": path.name,
        "started_at": started_at,
        "finished_at": now_iso(),
        "summary": parsed["summary"],
        "assessment": assessment,
        "ml": ml_result,
        "flows": parsed["flows"],
        "packets": parsed["packets"],
        "tls_events": parsed["tls_events"],
        "certificates": parsed.get("certificates", []),
        "dns_queries": parsed["dns_queries"],
    }

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = REPORT_DIR / f"window_{stamp}.json"
    pdf_path = REPORT_DIR / f"window_{stamp}.pdf"

    save_json(json_path, result)
    pdf_path.write_bytes(pdf_report(result))

    connection = database()
    try:
        cursor = connection.execute(
            """
            INSERT INTO windows (
                started_at, finished_at, capture_file,
                packet_count, flow_count, risk_score, posture,
                ml_status, anomaly_count, result_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                started_at,
                result["finished_at"],
                path.name,
                parsed["summary"]["packet_count"],
                parsed["summary"]["flow_count"],
                assessment["risk_score"],
                assessment["posture"],
                ml_result.get("status", "unavailable"),
                ml_result.get("anomaly_count", 0),
                json.dumps(result, default=str),
            )
        )
        window_id = cursor.lastrowid

        for finding in assessment.get("findings", []):
            if finding.get("severity") in ("Critical", "High", "Medium"):
                connection.execute(
                    """
                    INSERT INTO alerts (
                        window_id, created_at, severity,
                        category, title, evidence
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        window_id, now_iso(), finding["severity"],
                        "Security finding", finding["title"],
                        finding.get("evidence", "")
                    )
                )

        for anomaly in ml_result.get("anomalies", []):
            connection.execute(
                """
                INSERT INTO alerts (
                    window_id, created_at, severity,
                    category, title, evidence
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    window_id, now_iso(), "Info",
                    "ML anomaly",
                    f"Behavioural deviation: {anomaly.get('flow', 'Unknown flow')}",
                    anomaly.get("explanation", "")
                )
            )

        connection.commit()
    finally:
        connection.close()

    log(
        f"Window saved: {parsed['summary']['packet_count']} packets, "
        f"{parsed['summary']['flow_count']} flows, "
        f"risk {assessment['risk_score']}, "
        f"ML anomalies {ml_result.get('anomaly_count', 0)}"
    )
    log(f"Reports: {json_path.name}, {pdf_path.name}")


def handle_signal(signum, frame):
    global STOP
    STOP = True
    log("Stop requested; finishing current capture window.")


def run_service(interface, duration, keep_captures, keep_reports):
    global STOP

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    addresses = interface_addresses(interface)
    bpf_filter = capture_filter(addresses)

    log(f"Monitoring started on {interface}")
    log(f"Own-device addresses: {', '.join(addresses)}")
    log(f"Capture filter: {bpf_filter}")
    log(f"Window duration: {duration} seconds")

    try:
        while not STOP:
            started_at = now_iso()
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            path = LIVE_DIR / f"httpscope_live_{stamp}.pcapng"

            command = [
                executable(),
                "-i", interface,
                "-f", bpf_filter,
                "-a", f"duration:{duration}",
                "-q",
                "-w", str(path),
            ]

            log(f"Starting capture window: {path.name}")
            try:
                with LOG_PATH.open("a", encoding="utf-8") as error_log:
                    completed = subprocess.run(
                        command,
                        stdout=subprocess.DEVNULL,
                        stderr=error_log,
                        timeout=duration + 30,
                        check=False,
                    )

                if completed.returncode != 0:
                    log(f"Capture process exited with code {completed.returncode}")
                elif path.exists() and path.stat().st_size > 0:
                    process_capture(path, started_at)
                else:
                    log("Capture window produced no data.")
            except subprocess.TimeoutExpired:
                log("Capture process timed out.")
            except Exception as exc:
                log(f"Window failed: {type(exc).__name__}: {exc}")

            prune(LIVE_DIR, "httpscope_live_*.pcapng", keep_captures)
            prune(REPORT_DIR, "window_*.json", keep_reports)
            prune(REPORT_DIR, "window_*.pdf", keep_reports)

    finally:
        try:
            PID_PATH.unlink(missing_ok=True)
        except OSError:
            pass
        log("Monitoring stopped.")


def pid_is_running():
    if not PID_PATH.exists():
        return False
    try:
        pid = int(PID_PATH.read_text().strip())
        os.kill(pid, 0)
        return True
    except (ValueError, OSError):
        return False


def start(interface, duration, keep_captures, keep_reports):
    if pid_is_running():
        print("HTTPScope monitoring is already running.")
        return

    PID_PATH.unlink(missing_ok=True)

    log_handle = LOG_PATH.open("a", encoding="utf-8")
    process = subprocess.Popen(
        [
            sys.executable, "-m", "httpscope.monitor", "run",
            "--interface", interface,
            "--duration", str(duration),
            "--keep-captures", str(keep_captures),
            "--keep-reports", str(keep_reports),
        ],
        stdin=subprocess.DEVNULL,
        stdout=log_handle,
        stderr=log_handle,
        start_new_session=True,
        close_fds=True,
    )
    log_handle.close()

    time.sleep(1)
    if process.poll() is not None:
        raise RuntimeError(
            "Monitoring service failed to start. Check reports/monitoring/monitor.log"
        )

    PID_PATH.write_text(str(process.pid), encoding="utf-8")
    print(f"Monitoring started. PID: {process.pid}")
    print(f"Log: {LOG_PATH}")


def stop():
    if not pid_is_running():
        PID_PATH.unlink(missing_ok=True)
        print("Monitoring is not running.")
        return

    pid = int(PID_PATH.read_text().strip())
    os.kill(pid, signal.SIGTERM)
    print(f"Stop signal sent to monitoring process {pid}.")


def status():
    if pid_is_running():
        print("Status: RUNNING")
        print("PID:", PID_PATH.read_text().strip())
    else:
        print("Status: STOPPED")

    print("Database:", DB_PATH)
    print("Logs:", LOG_PATH)
    print("Reports:", REPORT_DIR)

    if DB_PATH.exists():
        connection = database()
        try:
            count = connection.execute(
                "SELECT COUNT(*) FROM windows"
            ).fetchone()[0]
            alerts = connection.execute(
                "SELECT COUNT(*) FROM alerts"
            ).fetchone()[0]
            print("Completed windows:", count)
            print("Stored alerts:", alerts)
        finally:
            connection.close()


def main():
    parser = argparse.ArgumentParser(description="HTTPScope passive monitor")
    sub = parser.add_subparsers(dest="command", required=True)

    for command in ("start", "run"):
        item = sub.add_parser(command)
        item.add_argument("--interface", required=True)
        item.add_argument("--duration", type=int, default=60)
        item.add_argument("--keep-captures", type=int, default=20)
        item.add_argument("--keep-reports", type=int, default=100)

    sub.add_parser("stop")
    sub.add_parser("status")
    args = parser.parse_args()

    if args.command == "start":
        if args.duration < 10:
            parser.error("Capture duration must be at least 10 seconds.")
        start(
            args.interface, args.duration,
            args.keep_captures, args.keep_reports
        )
    elif args.command == "run":
        run_service(
            args.interface, args.duration,
            args.keep_captures, args.keep_reports
        )
    elif args.command == "stop":
        stop()
    elif args.command == "status":
        status()


if __name__ == "__main__":
    main()

