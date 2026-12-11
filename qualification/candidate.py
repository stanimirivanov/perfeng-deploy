"""Build the reviewed synthetic checkout candidate."""

from pathlib import Path

from qualification import run_candidate


if __name__ == "__main__":
    raise SystemExit(run_candidate(Path(__file__).with_name("input.json")))
