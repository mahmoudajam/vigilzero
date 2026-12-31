"""Entry point for vigilzero-cli.exe: the CLI only, without the window's libraries."""
import sys

from vigilzero.cli import main

if __name__ == "__main__":
    sys.exit(main())
