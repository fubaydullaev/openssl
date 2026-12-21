"""Regression tests for public specimen candidate enumeration."""
import json
import unittest
from pathlib import Path

from candidate_pki_search import pairs, search, signature_pairs, specimen
from profile_evidence import Invalid
from reference_compare import catalog


class SearchTests(unittest.TestCase):
    def setUp(self):
        self.refs = catalog()
        self.fixture = json.loads((Path(__file__).parent /
                                   "synthetic-ozmst-csr.json").read_text())
        self.data = bytes.fromhex(self.fixture["csr_der"])

    def hash_adapter(self, data, table):
        self.assertEqual(data.hex(), self.fixture["request_info_der"])
        known = {bytes.fromhex(item["sbox_hex"]): bytes.fromhex(self.fixture["digests"][oid])
                 for oid, item in self.refs["hash"].items()}
        return known[table]

    def test_synthetic_csr_unique_encoding_and_aliases(self):
        result = search(self.data, "csr", self.hash_adapter, self.refs)
        self.assertEqual(len(result["candidate_matches"]), 1)
        match = result["candidate_matches"][0]
        self.assertEqual(match["rfc_curve_oids"], ["1.2.643.2.2.35.1", "1.2.643.2.2.36.0"])
        self.assertEqual(match["rfc_hash_oid"], "1.2.643.2.2.30.1")
        self.assertEqual((match["key_encoding"], match["key_coordinate_order"],
                          match["key_byte_order"]), ("octet_string", "xy", "little"))
        self.assertEqual((match["signature_encoding"], match["signature_component_order"],
                          match["signature_byte_order"]), ("raw", "sr", "big"))
        self.assertEqual(match["digest_integer_order"], "little")
        self.assertFalse(result["production_oid_assignment_verified"])

    def test_signature_mutation_has_no_match(self):
        bad = self.data[:-1] + bytes([self.data[-1] ^ 1])
        self.assertEqual(search(bad, "csr", self.hash_adapter, self.refs)["candidate_matches"], [])

    def test_bad_digest_has_no_match(self):
        result = search(self.data, "csr", lambda data, table: bytes(32), self.refs)
        self.assertEqual(result["candidate_matches"], [])

    def test_public_rfc_certificate(self):
        fixture = json.loads((Path(__file__).parent /
                              "rfc4491-certificate.json").read_text())
        data = bytes.fromhex(fixture["certificate_der"])
        _, signed, _, _ = specimen(data, "certificate")
        digests = {bytes.fromhex(item["sbox_hex"]): bytes.fromhex(fixture["digest_candidates"][oid])
                   for oid, item in self.refs["hash"].items()}

        def digest_adapter(message, table):
            self.assertEqual(message, signed)
            return digests[table]

        result = search(data, "certificate", digest_adapter, self.refs)
        self.assertEqual(len(result["candidate_matches"]), 1)
        self.assertEqual(result["candidate_matches"][0]["rfc_hash_oid"], "1.2.643.2.2.30.1")
        self.assertFalse(result["certificate_trust_verified"])

    def test_binary_and_integer_pair_decoding(self):
        from test_profile_evidence import der, seq
        raw = (1).to_bytes(32, "big") + (2).to_bytes(32, "big")
        self.assertIn(("raw", "big", (1, 2)), list(pairs(raw)))
        self.assertIn(("octet_string", "big", (1, 2)), list(pairs(der(4, raw))))
        integer_pair = seq(der(2, b"\x01"), der(2, b"\x00\x80"))
        self.assertIn(("der_integer_pair", "der", (1, 128)),
                      list(signature_pairs(integer_pair)))

    def test_refuses_non_public_or_wrong_kind(self):
        for data, kind in ((b"private key", "csr"), (self.data, "certificate")):
            with self.assertRaises(Invalid):
                specimen(data, kind)


if __name__ == "__main__":
    unittest.main()
