"""Entry point: ``python -m eval.adaptive <run file>`` (see :mod:`eval.adaptive.run`)."""

import sys

from eval.adaptive.run import main

if __name__ == "__main__":
    sys.exit(main())
