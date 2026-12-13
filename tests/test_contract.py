import copy
import json
from pathlib import Path
import unittest

try:
    from jsonschema import Draft202012Validator
except ImportError:
    Draft202012Validator = None

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipIf(Draft202012Validator is None, "install jsonschema for full contract validation")
class ContractTests(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads((ROOT / "contracts/graph-v1.schema.json").read_text())
        self.graph = json.loads((ROOT / "fixtures/graph-v1.json").read_text())
        Draft202012Validator.check_schema(self.schema)
        self.validator = Draft202012Validator(self.schema, format_checker=Draft202012Validator.FORMAT_CHECKER)

    def test_fixture_valid(self):
        self.validator.validate(self.graph)
        ids = {x["id"] for x in self.graph["nodes"]}
        self.assertEqual(len(ids), len(self.graph["nodes"]))
        obs = {x["id"] for x in self.graph["observations"]}
        for rel in self.graph["relationships"]:
            self.assertIn(rel["from_id"], ids)
            self.assertIn(rel["to_id"], ids)
            self.assertTrue(set(rel["observation_ids"]) <= obs)

    def test_raw_secret_field_rejected(self):
        graph = copy.deepcopy(self.graph)
        graph["nodes"][2]["password"] = "SYNTHETIC-CANARY"
        self.assertFalse(self.validator.is_valid(graph))

    def test_version_and_confidence_required(self):
        graph = copy.deepcopy(self.graph)
        graph["schema_version"] = 2
        self.assertFalse(self.validator.is_valid(graph))
        graph = copy.deepcopy(self.graph)
        del graph["relationships"][0]["confidence"]
        self.assertFalse(self.validator.is_valid(graph))
