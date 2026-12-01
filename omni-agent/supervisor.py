"""
OMNI-GUARD Windows Endpoint Agent Crash-Recovery Supervisor
Runs agent.py with bounded exponential backoff on unexpected crashes,
prevents infinite crash loops, and exits cleanly when agent.py exits with code 0.
"""

import os
import sys
import time
import subprocess

AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
AGENT_SCRIPT = os.path.join(AGENT_DIR, "agent.py")
MAX_RAPID_CRASHES = 10


def main() -> int:
    rapid_crashes = 0
    backoff = 2.0

    while True:
        start_ts = time.monotonic()
        proc = subprocess.run([sys.executable, AGENT_SCRIPT], cwd=AGENT_DIR)
        uptime = time.monotonic() - start_ts

        if proc.returncode == 0:
            return 0

        if uptime >= 60.0:
            rapid_crashes = 0
            backoff = 2.0
        else:
            rapid_crashes += 1
            if rapid_crashes >= MAX_RAPID_CRASHES:
                print(f"[OMNI-SUPERVISOR] Too many rapid crashes ({rapid_crashes}); stopping supervisor.")
                return proc.returncode

        print(f"[OMNI-SUPERVISOR] Agent exited with code {proc.returncode}. Restarting in {backoff:.0f}s...")
        time.sleep(backoff)
        backoff = min(backoff * 2.0, 60.0)


if __name__ == "__main__":
    raise SystemExit(main())
