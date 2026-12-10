"""Build the reviewed synthetic checkout candidate."""

import sys
from pathlib import Path

from qualification import build_candidate


if __name__ == "__main__":
    fixture = Path(__file__).with_name("input.json")
    sys.stdout.write(build_candidate(fixture, Path(sys.argv[1])) + "\n")
