"""Offline conformance vectors for the proposed writer record format."""

import hashlib
import json
import unittest
from copy import deepcopy
from pathlib import Path
from uuid import UUID

from jsonschema import Draft202012Validator

from handoff.bundle import digest, encode

SPEC_DIR = Path(__file__).resolve().parents[1] / "docs" / "specifications"
MEMBER = "sha256:c1e622fe43dbac96cb96443b035b4b62d177d30a762954db0944b2a1a0a1a829"
COMPACT = "d78bddc0e5f93e1b59be8eb421e62ccce5e1fb7bf95faf7d8adf674da1486a67"
REQUEST = "06bb73bc42100ed641f6ae166c0152d9aeee901e27e9756d24ffc244259dadbf"
OUTCOME = "3151f23d0b691755a4223de5729de76af5efc8a003ecc6d46f3382d8afc5fbd0"


def wire(record):
    text = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return (text + "\n").encode("utf-8")


def record_digest(record):
    return hashlib.sha256(wire(record)).hexdigest()


class WriterRecordVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = (SPEC_DIR / "installer-writer-records.md").read_text()
        cls.records = json.loads((SPEC_DIR / "cross-generation.json").read_bytes())
        schema = json.loads((SPEC_DIR / "writer-record.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema)

    def test_retained_and_request_bytes(self):
        # The two published example lines are independently encoded requests.
        block = self.spec.split("```json\n", 1)[1].split("\n```", 1)[0].splitlines()
        self.assertEqual(len(block), 2)
        member, request = map(json.loads, block)
        self.assertEqual(member["metadata"]["annotations"]["example.org/note"], "café")
        bound = deepcopy(member)
        bound["metadata"]["annotations"]["deploy.perfeng.dev/attempt"] = "a1"
        self.assertEqual(request, bound)
        self.assertEqual(digest(encode(member)), MEMBER)
        self.assertIn(MEMBER, self.spec)
        for obj, line, expected in zip((member, request), block, (COMPACT, REQUEST), strict=True):
            with self.subTest(digest=expected):
                self.assertEqual(wire(obj), line.encode("ascii") + b"\n")
                self.assertEqual(record_digest(obj), expected)
                self.assertIn(expected, self.spec)

    def test_cross_generation_chain(self):
        records = self.records
        for name, record in records.items():
            with self.subTest(record=name):
                self.validator.validate(record)
                self.assertEqual(record["clusterUID"], str(UUID(int=1)))
                self.assertEqual(record["leaseUID"], str(UUID(int=2)))
        intent, transfer, outcome = (records[k] for k in ("intent", "transfer", "outcome"))
        grant = record_digest(records["authorization"])
        for entry in (intent, transfer, outcome):
            self.assertEqual(entry["authorization"], grant)
        self.assertEqual([entry["seq"] for entry in (intent, transfer, outcome)], [2, 3, 4])
        self.assertEqual([entry["generation"] for entry in (intent, transfer, outcome)], [1, 1, 2])
        for previous, entry, decision_name, uid in (
            (intent, transfer, "transferDecision", 3),
            (transfer, outcome, "resolution", 4),
        ):
            decision = records[decision_name]
            with self.subTest(decision=decision_name):
                self.assertEqual(entry["prev"], record_digest(previous))
                self.assertEqual(decision["head"], entry["prev"])
                self.assertEqual(decision["intent"], record_digest(intent))
                self.assertEqual(decision["originalGeneration"], intent["generation"])
                self.assertEqual(decision["currentGeneration"], entry["generation"])
                ref = entry["detail"]["decision"]
                self.assertEqual(ref["uid"], str(UUID(int=uid)))
                self.assertEqual(ref["sha256"], record_digest(decision))
        self.assertEqual(transfer["detail"]["pendingIntent"], record_digest(intent))
        self.assertEqual(outcome["detail"]["intent"], record_digest(intent))
        self.assertEqual(outcome["detail"]["observed"], records["authorization"]["after"])
        self.assertEqual(record_digest(outcome), OUTCOME)
        self.assertIn(OUTCOME, self.spec)

    def test_changed_bytes_and_invalid_shapes(self):
        intent = self.records["intent"]
        self.assertNotEqual(hashlib.sha256(wire(intent)[:-1]).hexdigest(), record_digest(intent))
        # Change a valid scalar on the original intent. The retained transfer must detect it.
        changed = dict(intent, holderSession="another-session")
        self.validator.validate(changed)
        self.assertNotEqual(record_digest(changed), self.records["transfer"]["prev"])
        for invalid in (
            dict(intent, v=3),
            dict(intent, unexpected=True),
            dict(intent, detail=self.records["outcome"]["detail"]),
            dict(self.records["resolution"], transfer={}),
        ):
            self.assertFalse(self.validator.is_valid(invalid))
