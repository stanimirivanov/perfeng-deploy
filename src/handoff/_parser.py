"""Shared argument errors without private input values."""

import argparse
from typing import NoReturn
from .errors import Refused


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # Argparse diagnostics can echo arbitrary values from untrusted input.
        raise Refused(
            "invalid acquisition arguments"
            if "acquire-stream" in self.prog
            else "invalid command arguments"
        )
