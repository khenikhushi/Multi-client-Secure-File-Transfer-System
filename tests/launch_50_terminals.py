#!/usr/bin/env python3
"""Open separate XFCE terminals and automate the real interactive SFT CLI."""

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

PROJECT_DIR = Path(
    "/home/priyanshu13104/Desktop/NPS/Khushi/"
    "Multi-client-Secure-File-Transfer-System"
)
EXPECT_SCRIPT = Path(__file__).resolve().parent / "client_demo.expect"
UPLOAD_FILE = PROJECT_DIR / "testing files" / "example.txt"
DEFAULT_PASSWORD = "DemoPass123!"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--clients", type=int, default=50)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--password", default=DEFAULT_PASSWORD)
    parser.add_argument("--stagger", type=float, default=0.5)
    args = parser.parse_args()

    if not 1 <= args.clients <= 50:
        parser.error("--clients must be between 1 and 50")
    if len(args.password) < 8:
        parser.error("password must be at least 8 characters")
    for executable in ("xfce4-terminal", "expect"):
        if not shutil.which(executable):
            parser.error("Missing %s. Install with: sudo apt install xfce4-terminal expect"
                         % executable)

    required = [
        PROJECT_DIR,
        PROJECT_DIR / ".venv" / "bin" / "activate",
        PROJECT_DIR / "client.py",
        UPLOAD_FILE,
        EXPECT_SCRIPT,
    ]
    missing = [str(p) for p in required if not p.exists()]
    if missing:
        parser.error("Missing required path(s):\n  " + "\n  ".join(missing))

    env = os.environ.copy()
    env["SFT_DEMO_PASSWORD"] = args.password

    print("Secure File Transfer - visible automated CLI demo")
    print("Project: %s" % PROJECT_DIR)
    print("File:    %s" % UPLOAD_FILE)
    print("Server:  %s:%d" % (args.host, args.port))
    print("Clients: %d" % args.clients)
    print("Uploads use --overwrite so repeated demos work.")
    input("Start the server in another terminal, then press Enter...")

    launched = 0
    for client_id in range(1, args.clients + 1):
        title = "SFT Manual Demo - Client %02d" % client_id
        command = [
            "xfce4-terminal",
            "--disable-server",
            "--hold",
            "--title", title,
            "--working-directory", str(PROJECT_DIR),
            "--execute",
            "expect", str(EXPECT_SCRIPT),
            str(client_id), args.host, str(args.port),
        ]
        try:
            proc = subprocess.Popen(
                command,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            launched += 1
            print("[LAUNCHED %02d/%02d] %s (PID %d)" %
                  (client_id, args.clients, title, proc.pid), flush=True)
        except OSError as exc:
            print("[FAILED %02d] %s" % (client_id, exc), file=sys.stderr)
        time.sleep(max(0, args.stagger))

    print("\nTerminal launch requests: %d/%d" % (launched, args.clients))
    print("Verify each terminal shows [200 OK] for LOGIN and PUT.")
    print("Windows are held open for inspection.")
    return 0 if launched == args.clients else 1


if __name__ == "__main__":
    raise SystemExit(main())
