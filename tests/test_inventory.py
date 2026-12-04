import unittest

from handoff.inventory import build_inventory


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.stages = ["foundation", "workload"]
        self.delivery = dict(namespace="demo", kind="Secret", name="server",
                             role="storage owner", procedure="Provision server auth")
        self.container = {"name": "server", "env": [{"name": "CONFIG", "valueFrom": {
            "secretKeyRef": {"name": "server", "key": "config.json"}}}]}
        self.pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "s3"},
                    "spec": {"containers": [self.container]}}

    def record(self, manifest, stage="foundation"):
        return ("storage", "a" * 40, stage, "demo", manifest)

    def publish(self, records, **kwargs):
        return build_inventory({"name": "release"}, records, stages=self.stages,
                               classifications=[self.delivery], **kwargs)["requirements"]

    def test_external_key_has_effective_namespace_and_deadline(self):
        item, = self.publish([self.record(self.pod)])
        self.assertEqual((item["namespace"], item["keys"], item["deadline"], item["role"]),
                         ("demo", ["config.json"], "foundation", "storage owner"))

    def test_projected_and_whole_optional_inputs_stay_attributed(self):
        self.container["envFrom"] = [{"secretRef": {"name": "server", "optional": True}}]
        self.pod["spec"]["volumes"] = [{"name": "v", "projected": {"sources": [
            {"secret": {"name": "server", "items": [{"key": "other", "path": "mounted"}]}}]}}]
        self.pod["metadata"] = {"generateName": "example-"}
        item, = self.publish([self.record(self.pod)])
        self.assertEqual(item["keys"], ["config.json", "other"])
        self.assertTrue(item["wholeObject"])
        self.assertFalse(item["optional"])
        self.assertTrue(any(c["optional"] and c["wholeObject"] for c in item["consumers"]))

    def test_release_input_must_exist_with_required_keys_by_first_use(self):
        secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "server"},
                  "data": {"config.json": "never-publish-this"}}
        self.assertEqual(self.publish([self.record(self.pod), self.record(secret)]), [])
        item, = self.publish([self.record(secret, "workload"), self.record(self.pod)])
        self.assertEqual(item["deadline"], "foundation")
        secret["data"] = {"unrelated": "never-publish-this"}
        with self.assertRaisesRegex(ValueError, "config.json"):
            self.publish([self.record(self.pod), self.record(secret)])

    def test_controller_evidence_and_versioned_whole_object_contract(self):
        self.pod["spec"]["imagePullSecrets"] = [{"name": "server"}]
        self.delivery.update(producerStage="foundation", readiness="Observe Ready=True")
        contract = dict(application="storage", revision="a"*40, namespace="demo", kind="Secret",
                        name="server", keys=[".dockerconfigjson"])
        args = dict(stages=self.stages, classifications=[self.delivery], contracts=[contract])
        inventory = build_inventory({}, [self.record(self.pod, "workload")], **args)
        self.assertEqual(inventory["requirements"], [])
        gate, = inventory["controllerReadiness"]
        self.assertEqual(gate["keys"], [".dockerconfigjson", "config.json"])
        del self.delivery["readiness"]
        with self.assertRaisesRegex(ValueError, "readiness"):
            build_inventory({}, [self.record(self.pod, "workload")], **args)

    def test_comparison_tracks_changes_and_removals(self):
        from handoff.inventory import compare_inventories
        before = {"requirements": self.publish([self.record(self.pod)])}
        self.delivery.update(role="release owner")
        after = {"requirements": self.publish([self.record(self.pod, "workload")])}
        delta = compare_inventories(before, after)
        changed, = delta["changed"]
        self.assertEqual(changed["before"]["deadline"], "foundation")
        self.assertEqual(changed["after"]["role"], "release owner")
        self.assertEqual(compare_inventories(after, {"requirements": []})["removed"], after["requirements"])
