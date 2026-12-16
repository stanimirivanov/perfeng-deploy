"""Contract checks shared by the two isolated delivery candidates."""

import pytest
from storage.delivery import Destination, Package


def test_attempt_needs_independent_matching_readback():
    package = Package("v1", "synthetic", b"fixture")
    dest = Destination()
    dest.create(package)
    for wrong in (None, ("other", "v1"), ("uid-1", "v2")):
        with pytest.raises(ValueError):
            dest.recover(package, wrong)
    assert dest.creates == 1
    assert dest.recover(package, ("uid-1", "v1")) == package
    with pytest.raises(ValueError):
        dest.create(package)
    assert dest.creates == 1


def test_only_the_approved_target_and_version_can_replace_the_immutable_mount():
    current = Package("v1", "synthetic", b"first")
    dest = Destination()
    dest.create(current)
    for replacement in [
        Package("v2", "other", b"second"),
        Package("v2", "synthetic", b"second", "different-release"),
        Package("v1", "synthetic", b"first"),
    ]:
        with pytest.raises(ValueError):
            dest.replace(replacement, "uid-1")
    with pytest.raises(ValueError):
        dest.replace(Package("v2", "synthetic", b"second"), "foreign")
    assert dest.creates == 1 and dest.read() == ("uid-1", "v1")
