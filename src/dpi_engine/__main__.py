"""Allow ``python -m dpi_engine`` to run the command-line interface."""

from dpi_engine.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
