"""Classify external delivery requirements from selected Kubernetes objects."""

import unittest

from handoff.inventory import build_inventory


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.stages = ["foundation", "workload"]
        self.delivery = dict(
            namespace="demo",
            kind="Secret",
            name="server",
            role="storage owner",
            procedure="Provision server auth",
        )
        self.container = {
            "name": "server",
            "env": [
                {
                    "name": "CONFIG",
                    "valueFrom": {
                        "secretKeyRef": {"name": "server", "key": "config.json"}
                    },
                }
            ],
        }
        self.pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "s3"},
            "spec": {"containers": [self.container]},
        }

    def record(self, manifest, stage="foundation"):
        return ("storage", "a" * 40, stage, "demo", manifest)

    def publish(self, records, **kwargs):
        return build_inventory(
            {"name": "release"},
            records,
            stages=self.stages,
            classifications=[self.delivery],
            **kwargs,
        )["requirements"]

    def test_source_is_bound_to_the_classified_consumer(self):
        self.delivery["source"] = "generated"
        [row] = self.publish([self.record(self.pod)])
        self.assertEqual(row["source"], "generated")
        self.delivery["source"] = "controller"
        with self.assertRaisesRegex(ValueError, "supported input source"):
            self.publish([self.record(self.pod)])

    def test_external_key_has_effective_namespace_and_deadline(self):
        (item,) = self.publish([self.record(self.pod)])
        self.assertEqual(
            (item["namespace"], item["keys"], item["deadline"], item["role"]),
            ("demo", ["config.json"], "foundation", "storage owner"),
        )

    def test_projected_and_whole_optional_inputs_stay_attributed(self):
        self.container["envFrom"] = [
            {"secretRef": {"name": "server", "optional": True}}
        ]
        self.pod["spec"]["volumes"] = [
            {
                "name": "v",
                "projected": {
                    "sources": [
                        {
                            "secret": {
                                "name": "server",
                                "items": [{"key": "other", "path": "mounted"}],
                            }
                        }
                    ]
                },
            }
        ]
        self.pod["metadata"] = {"generateName": "example-"}
        (item,) = self.publish([self.record(self.pod)])
        self.assertEqual(item["keys"], ["config.json", "other"])
        self.assertTrue(item["wholeObject"])
        self.assertFalse(item["optional"])
        self.assertTrue(
            any(c["optional"] and c["wholeObject"] for c in item["consumers"])
        )

    def test_release_input_must_exist_with_required_keys_by_first_use(self):
        secret = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "server"},
            "data": {"config.json": "never-publish-this"},
        }
        self.assertEqual(self.publish([self.record(self.pod), self.record(secret)]), [])
        (item,) = self.publish([self.record(secret, "workload"), self.record(self.pod)])
        self.assertEqual(item["deadline"], "foundation")
        secret["data"] = {"unrelated": "never-publish-this"}
        with self.assertRaisesRegex(ValueError, "config.json"):
            self.publish([self.record(self.pod), self.record(secret)])

    def test_controller_evidence_and_versioned_whole_object_contract(self):
        self.pod["spec"]["imagePullSecrets"] = [{"name": "server"}]
        controller = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "controller"},
            "spec": {"template": {"spec": {"containers": [{"name": "operator"}]}}},
        }
        producer = dict(
            application="storage",
            revision="a" * 40,
            namespace="demo",
            kind="Deployment",
            name="controller",
        )
        self.delivery.update(
            producerStage="foundation",
            producer=producer,
            readiness="Observe server Secret and required keys after controller readiness",
        )
        contract = dict(
            application="storage",
            revision="a" * 40,
            namespace="demo",
            kind="Secret",
            name="server",
            keys=[".dockerconfigjson"],
        )
        args = dict(
            stages=self.stages, classifications=[self.delivery], contracts=[contract]
        )
        records = [self.record(controller), self.record(self.pod, "workload")]
        inventory = build_inventory({}, records, **args)
        self.assertEqual(inventory["requirements"], [])
        (gate,) = inventory["controllerReadiness"]
        self.assertEqual(gate["keys"], [".dockerconfigjson", "config.json"])
        self.assertEqual(gate["producer"], producer)
        with self.assertRaisesRegex(ValueError, "selected producer"):
            build_inventory({}, [self.record(self.pod, "workload")], **args)
        with self.assertRaisesRegex(ValueError, "earlier"):
            build_inventory(
                {}, [self.record(controller), self.record(self.pod)], **args
            )
        del self.delivery["readiness"]
        with self.assertRaisesRegex(ValueError, "readiness"):
            build_inventory({}, records, **args)

    def test_comparison_tracks_changes_and_removals(self):
        from handoff.inventory import compare_inventories

        before = {"requirements": self.publish([self.record(self.pod)])}
        self.delivery.update(role="release owner")
        after = {"requirements": self.publish([self.record(self.pod, "workload")])}
        delta = compare_inventories(before, after)
        (changed,) = delta["changed"]
        self.assertEqual(changed["before"]["deadline"], "foundation")
        self.assertEqual(changed["after"]["role"], "release owner")
        self.assertEqual(
            compare_inventories(after, {"requirements": []})["removed"],
            after["requirements"],
        )

    def test_selected_reference_form_must_be_accounted_for(self):
        self.pod["spec"]["volumes"] = [
            {
                "name": "unknown",
                "csi": {"nodePublishSecretRef": {"name": "private-field-value"}},
            }
        ]
        with self.assertRaisesRegex(ValueError, "storage@a{40} Pod/s3") as error:
            self.publish([self.record(self.pod)])
        self.assertNotIn("private-field-value", str(error.exception))

    def test_new_component_revision_cannot_reuse_old_key_contract(self):
        self.container["envFrom"] = [{"secretRef": {"name": "server"}}]
        contract = dict(
            application="storage",
            revision="b" * 40,
            namespace="demo",
            kind="Secret",
            name="server",
            keys=["pin-required"],
        )
        with self.assertRaisesRegex(ValueError, "contract"):
            self.publish([self.record(self.pod)], contracts=[contract])

    def test_gateway_certificate_namespace_and_route_trust(self):
        gateway = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gateway"},
            "spec": {
                "listeners": [
                    {
                        "tls": {
                            "certificateRefs": [
                                {"name": "server", "namespace": "other"}
                            ]
                        }
                    }
                ]
            },
        }
        self.delivery["namespace"] = "other"
        (item,) = self.publish([self.record(gateway)])
        self.assertEqual(
            (item["namespace"], item["keys"]), ("other", ["tls.crt", "tls.key"])
        )
        policy = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {"name": "trust"},
            "spec": {
                "validation": {
                    "caCertificateRefs": [
                        {"group": "", "kind": "ConfigMap", "name": "bundle"}
                    ]
                }
            },
        }
        self.delivery.update(namespace="demo", kind="ConfigMap", name="bundle")
        (item,) = self.publish([self.record(policy)])
        self.assertEqual((item["namespace"], item["keys"]), ("demo", ["ca.crt"]))

    def test_cross_application_same_stage_is_unordered(self):
        config = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "server"},
            "stringData": {"config.json": "never-publish-this"},
        }
        foreign = ("setup", "a" * 40, "foundation", "demo", config)
        (item,) = self.publish([self.record(self.pod), foreign])
        self.assertNotIn("never-publish-this", repr(item))
        with self.assertRaisesRegex(ValueError, "assign delivery role"):
            build_inventory(
                {},
                [self.record(self.pod), foreign],
                stages=self.stages,
                classifications=[],
            )
