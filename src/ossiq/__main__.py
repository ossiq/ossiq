"""The console entry point."""

import sys


def main() -> None:
    """Run the CLI.

    `ossiq hook` goes straight to the hook: an agent runs it before every command, and loading Typer
    and the scan pipeline would take longer than the command it is judging.
    """
    if sys.argv[1:2] == ["hook"] and "--help" not in sys.argv:
        from ossiq.hook import main as hook_main

        sys.exit(hook_main(sys.argv[2:]))
    from ossiq.cli import app

    app()


if __name__ == "__main__":
    main()
