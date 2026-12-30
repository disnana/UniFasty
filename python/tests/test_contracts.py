import unittest
from pathlib import Path

from unifasty.contracts import KINDS, decode, load_validators

DIRECTORY = Path(__file__).resolve().parents[2] / "contracts"


class ContractTest(unittest.TestCase):
    def test_shared(self):
        validators = load_validators(DIRECTORY)
        coverage = set()
        for case in decode((DIRECTORY / "cases.json").read_bytes()):
            kind, expected = case["schema"], case["valid"]
            coverage.add((kind, expected))
            with self.subTest(case=case["name"]):
                self.assertIs(validators[kind].is_valid(case["value"]), expected)
        self.assertEqual(coverage, {(k, b) for k in KINDS for b in (True, False)})

    def test_wire(self):
        for value in (br'{"a":0,"\u0061":1}', b"1.0", b"1e0", b"NaN", b"\xff",
                      br'"\ud800"', b"[" * 33 + b"]" * 33, b" " * 1048576 + b"1"):
            with self.subTest(prefix=value[:32]), self.assertRaises(ValueError):
                decode(value)
        self.assertEqual(decode(b"[" * 32 + b"]" * 32)[0], decode(b"[" * 31 + b"]" * 31))
