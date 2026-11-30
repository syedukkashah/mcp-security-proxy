"""Entry point: ``python -m eval.run <run file>`` (see :mod:`eval.runner.cli`)."""

import sys

from eval.runner.cli import main

if __name__ == "__main__":
    sys.exit(main())
