"""Module entrypoint for ``python -m wallfacer.cli``."""

from __future__ import annotations

import sys

from wallfacer.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
