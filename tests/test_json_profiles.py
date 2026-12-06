"""Exercise both JSON profiles through their public serialization boundary."""

import json
from hypothesis import given, strategies as st
from handoff.canonical_json import Encoding, encode, parse_json
from handoff.errors import Code, catalog
from handoff import Refused
import pytest

json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.text()
    | st.floats(allow_nan=False, allow_infinity=False),
    lambda child: (
        st.lists(child, max_size=5) | st.dictionaries(st.text(), child, max_size=5)
    ),
    max_leaves=12,
)


@given(st.dictionaries(st.text(), json_values, max_size=5))
def test_round_trip(metadata):
    retained = encode(metadata)
    assert (
        retained
        == (
            json.dumps(metadata, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        ).encode()
    )
    for profile in Encoding:
        assert parse_json(encode(metadata, profile)) == metadata


def test_refusal_catalog_covers_all_categories():
    assert set(catalog()) == set(Code)
    with pytest.raises(Refused) as refused:
        parse_json(b'{"token":0,"token":1}')
    assert refused.value.code is Code.JSON_DUPLICATE


@pytest.mark.parametrize("value", [float("inf"), {"non_json": object()}])
def test_unencodable_release_input_has_a_typed_refusal(value):
    with pytest.raises(Refused) as refused:
        encode(value)
    assert refused.value.code is Code.JSON_SYNTAX
