"""Module entrypoint for running DevCheck via `python -m devcheck`."""

from __future__ import annotations

import sys

from devcheck.cli import main

if __name__ == "__main__":
    sys.exit(main())
