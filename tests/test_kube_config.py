"""Stage 18b: a cluster's configuration is validated and canonical: the image is pinned by digest, the controller reaches the API from inside or by an address and a stored key (never a
kubeconfig file), model servers and the controller are literal private addresses, and nothing in it is a default for any cluster, registry or model."""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from forgecommand import kube_config
from forgecommand.inference_policy import InferenceNetworkPolicy
from forgecommand.kube_config import EXAMPLE, ClusterConfigError, config_digest, from_stored, image_digest_of, load_config_text, parse_config

DIGEST = "b" * 64
PINNED = f"registry.example.test/forgecommand-worker@sha256:{DIGEST}"


def body(**changes):
    value = copy.deepcopy(EXAMPLE)
    value["image"] = PINNED
    value.update(changes)
    return value


class ConfigurationTests(unittest.TestCase):
    def test_a_good_configuration_is_canonical_and_its_digest_is_stable_whatever_the_key_order(self) -> None:
        first = parse_config(body())
        shuffled = dict(reversed(list(body().items())))
        second = parse_config(shuffled)
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(config_digest(first.body), first.digest)
        self.assertEqual(DIGEST, first.image_digest)
        self.assertEqual("sandbox", first.isolation)
        self.assertNotEqual(first.digest, parse_config(body(namespace="other-namespace")).digest, "any change is a different version")

    def test_the_image_must_be_pinned_by_a_digest(self) -> None:
        for image in ("registry.example.test/forgecommand-worker:latest", "registry.example.test/forgecommand-worker", "registry.example.test/forgecommand-worker@sha256:" + "z" * 64,
                      "registry.example.test/forgecommand-worker@sha256:" + "b" * 63):
            with self.assertRaises(ClusterConfigError) as caught:
                parse_config(body(image=image))
            self.assertIn("digest", str(caught.exception))
            self.assertIn("Nothing was changed", str(caught.exception))

    def test_how_the_controller_reaches_the_api_is_in_cluster_or_an_address_with_a_stored_key_and_never_a_kubeconfig_file(self) -> None:
        self.assertEqual({"mode": "in-cluster"}, parse_config(body(access={"mode": "in-cluster"})).access)
        for access in ({"mode": "kubeconfig", "path": "/home/someone/.kube/config"}, {"mode": "outside", "server": "http://cluster.example.test:6443", "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n", "key": "k"},
                       {"mode": "outside", "server": "https://cluster.example.test:6443", "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n", "key": "k", "token": "abc"},
                       {"mode": "outside", "server": "https://user:pw@cluster.example.test:6443", "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n", "key": "k"},
                       {"mode": "outside", "server": "https://cluster.example.test:6443", "ca_certificate_pem": "-----BEGIN PRIVATE KEY-----\nx\n", "key": "k"},
                       {"mode": "outside", "server": "https://cluster.example.test:6443", "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n", "key": "bad key name"},
                       {"mode": "outside", "server": "https://192.0.2.10:6443", "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n", "key": "k"},
                       {"mode": "outside", "server": "https://[2001:db8::1]:6443", "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n", "key": "k"},
                       {"mode": "in-cluster", "server": "https://cluster.example.test"}):
            with self.assertRaises(ClusterConfigError, msg=str(access)):
                parse_config(body(access=access))

    def test_the_authority_certificate_is_certificate_blocks_only_one_or_a_chain(self) -> None:
        block = "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAKHBfpegPjMCMA0\n-----END CERTIFICATE-----\n"
        access = {"mode": "outside", "server": "https://cluster.example.test:6443", "key": "k"}
        parse_config(body(access={**access, "ca_certificate_pem": block}))
        parse_config(body(access={**access, "ca_certificate_pem": block + block}))          # a chain
        for text in ("a note before it\n" + block, block + "and a note after\n", block + "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n", "-----BEGIN CERTIFICATE-----\nnot base64 !!\n-----END CERTIFICATE-----\n",
                     "", "-----BEGIN CERTIFICATE-----\n"):
            with self.subTest(text[:30]):
                with self.assertRaises(ClusterConfigError):
                    parse_config(body(access={**access, "ca_certificate_pem": text}))

    def test_pods_that_reach_the_listener_unchanged_is_an_off_by_default_setting_that_changes_the_digest_only_when_on(self) -> None:
        plain = parse_config(body())
        self.assertFalse(plain.pods_reach_listener_unchanged)
        self.assertNotIn("pods_reach_listener_unchanged", plain.body)
        self.assertEqual(plain.digest, parse_config(body(pods_reach_listener_unchanged=False)).digest, "off is the same configuration as not saying")
        on = parse_config(body(pods_reach_listener_unchanged=True))
        self.assertTrue(on.pods_reach_listener_unchanged)
        self.assertNotEqual(plain.digest, on.digest)
        with self.assertRaises(ClusterConfigError):
            parse_config(body(pods_reach_listener_unchanged="yes"))

    def test_no_secret_belongs_in_a_configuration_and_unknown_settings_are_refused(self) -> None:
        with self.assertRaises(ClusterConfigError) as caught:
            parse_config(body(kubeconfig="/home/someone/.kube/config"))
        self.assertIn("does not know", str(caught.exception))
        with self.assertRaises(ClusterConfigError):
            parse_config(body(token="a-token"))
        text = json.dumps(parse_config(body()).body)
        self.assertNotIn("Bearer", text)

    def test_isolation_is_chosen_and_never_assumed(self) -> None:
        without = body()
        del without["isolation"]
        with self.assertRaises(ClusterConfigError) as caught:
            parse_config(without)
        self.assertIn("sandbox", str(caught.exception))
        self.assertIn("pod-only", str(caught.exception))
        self.assertEqual("pod-only", parse_config(body(isolation="pod-only")).isolation)
        with self.assertRaises(ClusterConfigError):
            parse_config(body(isolation="none"))

    def test_pods_reach_the_controller_and_the_model_servers_by_literal_private_address_and_port(self) -> None:
        for change in ({"controller": {"address": "worker.example.test", "port": 9443, "server_name": "worker.example.test"}},
                       {"controller": {"address": "10.0.0.10", "port": 0, "server_name": "worker.example.test"}},
                       {"controller": {"address": "0.0.0.0", "port": 9443, "server_name": "worker.example.test"}},
                       {"model_endpoints": [dict(EXAMPLE["model_endpoints"][0], address="models.example.test")]},
                       {"model_endpoints": [dict(EXAMPLE["model_endpoints"][0], address="203.0.113.5")]},        # not a private address: the agent's inference policy refuses it
                       {"model_endpoints": [dict(EXAMPLE["model_endpoints"][0], port=80)]},
                       {"model_endpoints": []},
                       {"canaries": [{"address": "not-an-address", "port": 443}]}):
            with self.assertRaises(ClusterConfigError, msg=str(change)):
                parse_config(body(**change))
        config = parse_config(body())
        self.assertEqual("http://10.0.0.20:8000", config.endpoints[0].url)
        self.assertEqual(["10.0.0.20"], config.inference_policy()["private_targets"])
        policy = config.inference_policy()
        self.assertIs(True, policy["insecure_network"])       # the cluster configuration is the operator's declaration of its plain-HTTP endpoints
        from forgecommand.inference_policy import InferenceNetworkPolicy
        rebuilt = InferenceNetworkPolicy.from_body(policy)
        self.assertTrue(rebuilt.insecure_network)
        self.assertTrue(rebuilt.plain_http_acknowledged)
        self.assertTrue(rebuilt.declares_host("10.0.0.20"))
        self.assertEqual(policy, rebuilt.to_body())

    def test_pods_must_have_limits_so_they_cannot_use_unbounded_memory_or_processor_time(self) -> None:
        with self.assertRaises(ClusterConfigError) as caught:
            parse_config(body(resources={"requests": {"cpu": "1"}}))
        self.assertIn("limit", str(caught.exception))
        with self.assertRaises(ClusterConfigError):
            parse_config(body(resources={"limits": {"cpu": "two", "memory": "4Gi"}}))
        facts = parse_config(body(resources={"limits": {"cpu": "1500m", "memory": "8Gi"}})).facts()
        self.assertEqual((2, 8192, "linux", "x86_64"), (facts["cpu_cores"], facts["memory_mib"], facts["os"], facts["arch"]))

    def test_times_are_bounded(self) -> None:
        for change in ({"active_deadline_seconds": 10}, {"active_deadline_seconds": 10**7}, {"start_window_seconds": 5}, {"start_window_seconds": True}):
            with self.assertRaises(ClusterConfigError, msg=str(change)):
                parse_config(body(**change))

    def test_a_malformed_text_and_a_non_object_are_refused_in_plain_words(self) -> None:
        for text in ("{not json", "[]", '"text"'):
            with self.assertRaises(ClusterConfigError):
                load_config_text(text)

    def test_the_example_names_nothing_of_any_real_environment(self) -> None:
        text = json.dumps(EXAMPLE)
        for word in ("cluster.example.test", "registry.example.test", "example-namespace", "worker.example.test"):
            self.assertIn(word, text)
        self.assertNotIn("kubeconfig", text.lower())
        self.assertEqual("sandbox", EXAMPLE["isolation"])

    def test_the_image_digest_is_read_from_what_a_cluster_reports(self) -> None:
        self.assertEqual(DIGEST, image_digest_of(f"registry.example.test/forgecommand-worker@sha256:{DIGEST}"))
        self.assertEqual(DIGEST, image_digest_of(f"docker-pullable://registry.example.test/forgecommand-worker@sha256:{DIGEST}"))
        self.assertIsNone(image_digest_of(""))
        self.assertIsNone(image_digest_of(None))
        self.assertIsNone(image_digest_of("registry.example.test/forgecommand-worker:latest"))


# ---- pinned TLS model endpoints and insecure_network (SOL-MAX H-05 h05i1)
#: sha256 of the canonical body of ``body()`` minus ``insecure_network`` (the stored form before that key existed), recorded before the change; and with pods_reach_listener_unchanged.
STORED_DIGEST = "5b8cb525d95bff615e2852c3f0219de8021f40e7167af7b40f6ae23ffd4351ba"
STORED_DIGEST_UNCHANGED_LISTENER = "0c1e74c3dad22fc0b98d95d805778b02a7f539b783d5ffd1eefea9519d967c51"


def make_certificate(*, ips=("10.0.0.20",), expired=False, ca=False, key_text=False):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    before, after = (now - datetime.timedelta(days=5), now - datetime.timedelta(days=1)) if expired else (now - datetime.timedelta(days=1), now + datetime.timedelta(days=30))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example model")])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(before).not_valid_after(after).add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ips:
        import ipaddress
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips]), critical=False)
    certificate = builder.sign(key, hashes.SHA256())
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
    return pem, hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest(), key


def legacy(**changes):
    """A body as stored before insecure_network existed (the key absent)."""
    value = body(**changes)
    value.pop("insecure_network", None)
    return value


def tls_body(*, tls=None, address="10.0.0.20", port=8443, second=None, **changes):
    value = body(**{"insecure_network": False, **changes})
    endpoint = {**value["model_endpoints"][0], "address": address, "port": port, "tls": tls}
    value["model_endpoints"] = [endpoint] + ([second] if second else [])
    return value


class TlsEndpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pem, self.digest, self.key = make_certificate()
        self.tls = {"pin_sha256": self.digest, "certificate_pem": self.pem}

    def refused(self, value, *words, **options):
        with self.assertRaises(ClusterConfigError) as caught:
            parse_config(value, **options)
        text = str(caught.exception)
        for word in words:
            self.assertIn(word, text)
        self.assertIn("Nothing was changed", text)
        return text

    def test_a_leaf_pin_gives_an_https_url_and_the_certificate_travels_in_the_body(self) -> None:
        config = parse_config(tls_body(tls=self.tls), submitted=True)
        self.assertEqual("https://10.0.0.20:8443", config.endpoints[0].url)
        self.assertEqual(self.tls, config.body["model_endpoints"][0]["tls"])
        self.assertEqual("http://10.0.0.20:8000", parse_config(body()).endpoints[0].url)

    def test_each_tls_refusal_names_the_endpoint_and_says_how_to_fix_it(self) -> None:
        other_pem, other_digest, _ = make_certificate()
        cases = {
            "machine mode": ({**self.tls, "mode": "machine"}, "machine is not allowed"),
            "another key": ({**self.tls, "client_key": "/x"}, "does not know"),
            "both digests (S2)": ({**self.tls, "ca_pem_sha256": self.digest}, "not both"),
            "neither digest": ({"certificate_pem": self.pem}, "neither"),
            "uppercase digest": ({"pin_sha256": self.digest.upper(), "certificate_pem": self.pem}, "64 lowercase hex"),
            "short digest": ({"pin_sha256": self.digest[:60], "certificate_pem": self.pem}, "64 lowercase hex"),
            "no certificate": ({"pin_sha256": self.digest}, "certificate_pem"),
            "two certificates": ({**self.tls, "certificate_pem": self.pem + other_pem}, "exactly one certificate"),
            "a private key": ({**self.tls, "certificate_pem": self.pem + "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"}, "never a private key"),
            "text around it": ({**self.tls, "certificate_pem": "note\n" + self.pem}, "exactly one certificate"),
            "wrong digest": ({"pin_sha256": other_digest, "certificate_pem": self.pem}, "does not match pin_sha256"),
            "not an object": ("yes", "tls must be an object"),
        }
        for label, (tls, words) in cases.items():
            with self.subTest(label):
                self.refused(tls_body(tls=tls), "'example-model'", words)

    def test_an_authority_digest_works_and_is_checked_the_same_way(self) -> None:
        pem, digest, _ = make_certificate(ips=(), ca=True)
        config = parse_config(tls_body(tls={"ca_pem_sha256": digest, "certificate_pem": pem}), submitted=True)    # no IP-SAN check for an authority
        self.assertEqual(digest, config.endpoints[0].trust_digest)
        self.refused(tls_body(tls={"ca_pem_sha256": self.digest, "certificate_pem": pem}), "does not match ca_pem_sha256")

    def test_expiry_and_the_ip_san_are_checked_only_when_submitted(self) -> None:
        expired_pem, expired_digest, _ = make_certificate(expired=True)
        wrong_pem, wrong_digest, _ = make_certificate(ips=("10.0.0.99",))
        bare_pem, bare_digest, _ = make_certificate(ips=())
        expired = tls_body(tls={"pin_sha256": expired_digest, "certificate_pem": expired_pem})
        wrong = tls_body(tls={"pin_sha256": wrong_digest, "certificate_pem": wrong_pem})
        bare = tls_body(tls={"pin_sha256": bare_digest, "certificate_pem": bare_pem})
        self.refused(expired, "'example-model'", "expired", submitted=True)
        self.refused(wrong, "'example-model'", "10.0.0.20", "subject alternative names", submitted=True)
        self.refused(bare, "subject alternative names", submitted=True)
        for value in (expired, wrong, bare):       # a stored version is read back unchanged
            stored = parse_config(value)
            self.assertEqual(stored.body, from_stored(json.dumps(stored.body)).body)
        with self.assertRaises(ClusterConfigError):
            load_config_text(json.dumps(expired))
        expired_authority_pem, expired_authority, _ = make_certificate(expired=True, ca=True, ips=())
        self.refused(tls_body(tls={"ca_pem_sha256": expired_authority, "certificate_pem": expired_authority_pem}), "expired", submitted=True)

    def test_the_submitted_path_needs_no_cryptography_package(self) -> None:
        import sys
        from unittest.mock import patch
        expired_pem, expired_digest, _ = make_certificate(expired=True)      # made first: the test's own certificates need the package, the code under test must not
        wrong_pem, wrong_digest, _ = make_certificate(ips=("10.0.0.99",))
        with patch.dict(sys.modules, {"cryptography": None, "cryptography.x509": None}):
            parse_config(tls_body(tls=self.tls), submitted=True)
            self.refused(tls_body(tls={"pin_sha256": expired_digest, "certificate_pem": expired_pem}), "expired", submitted=True)
            self.refused(tls_body(tls={"pin_sha256": wrong_digest, "certificate_pem": wrong_pem}), "subject alternative names", submitted=True)

    def test_an_unreadable_openssl_is_refused_in_plain_words_naming_the_endpoint(self) -> None:
        from unittest.mock import patch
        from forgecommand.machine_ca import MachineAuthorityError
        with patch("forgecommand.machine_ca.run_openssl", side_effect=MachineAuthorityError("gone")):
            self.refused(tls_body(tls=self.tls), "'example-model'", "openssl version", submitted=True)

    def test_a_tls_endpoint_must_own_its_address_and_port(self) -> None:
        plain = {"name": "plain-model", "address": "10.0.0.20", "port": 8443, "model_identity": "a/b", "served_model_id": "b"}
        self.refused(tls_body(tls=self.tls, second=plain, insecure_network=True), "'example-model'", "own", "10.0.0.20:8443")
        second = {**plain, "name": "second-pin", "tls": self.tls}
        self.refused(tls_body(tls=self.tls, second=second), "own")
        other_port = {**plain, "port": 8444}
        parse_config(tls_body(tls=self.tls, second=other_port, insecure_network=True))         # another socket is fine
        shared = [{**plain, "name": name, "port": 8000} for name in ("a-one", "a-two")]        # plain endpoints may still share a socket
        value = body()
        value["model_endpoints"] = shared
        parse_config(value, submitted=True)

    def test_insecure_network_false_names_each_plain_endpoint_and_both_fixes(self) -> None:
        plain = {"name": "plain-model", "address": "10.0.0.21", "port": 8000, "model_identity": "a/b", "served_model_id": "b"}
        text = self.refused(tls_body(tls=self.tls, second=plain), "plain-model", "add tls", "insecure_network to true")
        self.assertNotIn("example-model", text)
        value = body(insecure_network=False)
        self.refused(value, "example-model", "add tls", "insecure_network to true")             # refused on a stored read too: false always means all-TLS
        with self.assertRaises(ClusterConfigError):
            from_stored(json.dumps(value))
        self.refused(body(insecure_network="no"), "true or false")

    def test_a_submitted_configuration_with_a_plain_endpoint_must_state_insecure_network(self) -> None:
        value = legacy()
        self.refused(value, "example-model", "insecure_network to true", submitted=True)
        parse_config(value)                                                                       # a stored version without the key still reads
        with self.assertRaises(ClusterConfigError):
            load_config_text(json.dumps(value))
        parse_config(body(insecure_network=True), submitted=True)
        all_tls = tls_body(tls=self.tls)
        del all_tls["insecure_network"]
        parse_config(all_tls, submitted=True)                                                     # all-TLS may omit it
        self.assertNotIn("insecure_network", parse_config(all_tls, submitted=True).body)

    def test_an_existing_stored_body_keeps_its_digest_and_the_key_is_in_the_body_only_when_present(self) -> None:
        stored = legacy()
        self.assertEqual(STORED_DIGEST, parse_config(stored).digest)
        self.assertEqual(STORED_DIGEST, from_stored(json.dumps(stored)).digest)
        self.assertEqual(STORED_DIGEST_UNCHANGED_LISTENER, parse_config(legacy(pods_reach_listener_unchanged=True)).digest)
        self.assertNotIn("insecure_network", parse_config(stored).body)
        self.assertTrue(parse_config(stored).insecure_network)
        explicit = parse_config(body())
        self.assertNotEqual(STORED_DIGEST, explicit.digest)
        self.assertTrue(explicit.body["insecure_network"])
        self.assertFalse(parse_config(tls_body(tls=self.tls)).insecure_network)

    def test_an_all_tls_policy_has_no_plaintext_keys_and_round_trips(self) -> None:
        config = parse_config(tls_body(tls=self.tls), submitted=True)
        policy = config.inference_policy()
        self.assertEqual({"private_targets", "tls"}, set(policy))
        self.assertEqual([{"address": "10.0.0.20", "port": 8443, "mode": "pinned", "pin_sha256": self.digest}], policy["tls"])
        parsed = InferenceNetworkPolicy.from_body(policy)
        self.assertFalse(parsed.allow_plain_http)
        self.assertFalse(parsed.insecure_network)
        self.assertIsNone(parsed.acknowledgement)
        self.assertEqual(parsed, InferenceNetworkPolicy.from_body(parsed.to_body()))
        self.assertEqual([{"sha256": self.digest, "pem": self.pem}], config.trust_material())

    def test_a_mixed_policy_keeps_the_plaintext_keys_and_an_authority_entry_uses_ca_pem_sha256(self) -> None:
        ca_pem, ca_digest, _ = make_certificate(ips=(), ca=True)
        plain = {"name": "plain-model", "address": "10.0.0.21", "port": 8000, "model_identity": "a/b", "served_model_id": "b"}
        authority = {"name": "ca-model", "address": "10.0.0.22", "port": 8443, "model_identity": "a/b", "served_model_id": "b", "tls": {"ca_pem_sha256": ca_digest, "certificate_pem": ca_pem}}
        value = tls_body(tls=self.tls, second=plain, insecure_network=True)
        value["model_endpoints"].append(authority)
        value["model_endpoints"].append({**authority, "name": "ca-model-two", "address": "10.0.0.23"})
        config = parse_config(value, submitted=True)
        policy = config.inference_policy()
        self.assertTrue(policy["allow_plain_http"] and policy["insecure_network"])
        self.assertRegex(policy["acknowledgement"], r"^[0-9a-f]{64}$")
        self.assertIn({"address": "10.0.0.22", "port": 8443, "mode": "pinned", "ca_pem_sha256": ca_digest}, policy["tls"])
        parsed = InferenceNetworkPolicy.from_body(policy)
        self.assertTrue(parsed.plain_http_acknowledged)
        self.assertEqual(3, len(parsed.tls))
        self.assertEqual(sorted([self.digest, ca_digest]), [item["sha256"] for item in config.trust_material()])     # one per distinct digest
        self.assertEqual(2, len(config.trust_material()))

    def test_a_plain_only_policy_is_what_it_was(self) -> None:
        policy = parse_config(legacy()).inference_policy()
        self.assertEqual({"private_targets", "allow_plain_http", "acknowledgement", "insecure_network"}, set(policy))
        self.assertEqual(hashlib.sha256(b"cluster model servers 10.0.0.20 declared in the cluster configuration").hexdigest(), policy["acknowledgement"])


if __name__ == "__main__":
    unittest.main()
