"""Run the handoff CLI with the process arguments."""

import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
