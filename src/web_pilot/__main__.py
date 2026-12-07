"""Allow running the web-pilot CLI via `python -m web_pilot`."""

from __future__ import annotations

from web_pilot.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
