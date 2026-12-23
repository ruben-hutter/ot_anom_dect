#!/usr/bin/env python3
"""Signal Python processes whose first script argument exactly matches a path.

The minimal node image has no pkill. Reading /proc avoids installing packages
or accidentally killing the supervisor/NTP client merely because server.py is
present in its command-line arguments.
"""
import os
import signal
import sys


def signal_script(script: str, sig: int = signal.SIGTERM) -> int:
    count = 0
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as stream:
                argv = stream.read().split(b"\0")
            interpreter = os.path.basename(argv[0].decode())
            target = argv[1].decode() if len(argv) > 1 else ""
            if interpreter.startswith("python") and target == script:
                os.kill(int(entry), sig)
                count += 1
        except (FileNotFoundError, ProcessLookupError, PermissionError,
                UnicodeDecodeError, IndexError):
            continue
    print(f"signalled {count} process(es) running {script}", flush=True)
    return count


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} /absolute/script.py")
    raise SystemExit(0 if signal_script(sys.argv[1]) else 2)
