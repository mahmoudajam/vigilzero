"""Entry point for vigilzero.exe: the window without a subcommand, the CLI with one."""
import sys

from vigilzero.cli import gui_data_dir, main


def start():
    data = gui_data_dir(sys.argv[1:])
    if data is None:
        return main()
    try:
        from vigilzero.gui.app import run
    except ImportError as e:
        print(f"error: the window needs PySide6-Essentials ({e})", file=sys.stderr)
        return 1
    return run(data)


if __name__ == "__main__":
    sys.exit(start())
