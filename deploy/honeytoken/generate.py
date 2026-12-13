"""Write the honeytoken credentials file with obviously fake, non-functional values.

The values are AWS's documented example credentials (AKIAIOSFODNN7EXAMPLE ...) plus an explicit
"FAKE" marker, so they can never be mistaken for, or work as, real secrets. Usage:
``python generate.py PATH [--owner USER]``. Prints the path and the auditd watch key.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

WATCH_KEY = "mirage_honeytoken"
CONTENT = """# MIRAGE MESH HONEYTOKEN - FAKE CREDENTIALS, NOT VALID ANYWHERE
[backup]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
region = us-east-1
"""


def generate(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(CONTENT, encoding="utf-8", newline="\n")
    os.chmod(path, 0o644)  # readable by any local account: reading it is the signal
    return path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    a = ap.parse_args(argv)
    p = generate(Path(a.path))
    print(f"honeytoken={p} watch_key={WATCH_KEY}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
