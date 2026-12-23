#!/usr/bin/env python3
"""Shift-hour operator CLI, also safe as Python's stdlib `operator` import.

Every /opt/modbus script has this directory first on sys.path. Python's enum
module imports stdlib operator while re initializes, so this required filename
must re-export the real stdlib implementation when imported as `operator`.
The actual operator console daemon lives in operator_daemon.py.
"""
import os
import sys

if __name__ == "operator":
    here = os.path.dirname(os.path.abspath(__file__))
    for directory in sys.path:
        candidate = os.path.join(directory or os.getcwd(), "operator.py")
        if os.path.dirname(os.path.abspath(candidate)) == here:
            continue
        if os.path.isfile(candidate):
            with open(candidate, "rb") as source:
                exec(compile(source.read(), candidate, "exec"), globals())
            break
    else:
        raise ImportError("cannot locate Python stdlib operator.py")
elif __name__ == "__main__":
    from operator_daemon import main, selftest

    if "--selftest" in sys.argv[1:]:
        raise SystemExit(selftest())
    main()
