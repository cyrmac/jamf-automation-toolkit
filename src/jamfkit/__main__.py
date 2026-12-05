"""Allow ``python -m jamfkit``."""

from jamfkit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
