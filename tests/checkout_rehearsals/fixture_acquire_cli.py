"""Run the shipped Handoff CLI with only checkout fixture TLS transport adapted."""

import runpy
import sys

from acquisition_wire import fixture_transport


if __name__ == "__main__":
    port, cert = sys.argv[1:3]
    del sys.argv[1:3]
    with fixture_transport(int(port), cert):
        runpy.run_module("handoff", run_name="__main__", alter_sys=True)
