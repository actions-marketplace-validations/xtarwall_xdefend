"""python -m xdefend_console login (also the `xdefend` command of the xdefend-console dist): see login.py."""
import os
import sys

from xdefend_console.login import LOGIN_USAGE, run_login


def _out(s):
    # flushed at once: the page and code must show even when stdout is a pipe (| tee, a wrapper)
    sys.stdout.write(s)
    sys.stdout.flush()


def main(argv=None):
    a = sys.argv[1:] if argv is None else list(argv)
    if a[:1] == ["login"]:
        try:
            return run_login(a[1:], os.environ, _out, sys.stderr.write)
        except KeyboardInterrupt:
            sys.stderr.write("xdefend login: stopped. Nothing was stored.\n")
            return 1
    out = sys.stdout if a[:1] in (["help"], ["--help"], ["-h"]) else sys.stderr
    out.write("XDefend console plug-in.\n" + LOGIN_USAGE + "\n")
    return 0 if out is sys.stdout else 2


if __name__ == "__main__":
    sys.exit(main())
