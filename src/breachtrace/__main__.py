"""Allow `python -m breachtrace` execution."""

from breachtrace.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
