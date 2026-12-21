"""Public RFC reference checks; no assignment of national parameter OIDs."""
import copy
import json
import unittest
from pathlib import Path

from profile_evidence import Invalid, inspect, probable_prime, point_mul
from reference_compare import (catalog, compare, curve_tuple, reference_pki_shape,
                               table_bytes, verify_reference_self_signature)


class ReferenceTests(unittest.TestCase):
    def setUp(self):
        self.refs = catalog()
        fixture = json.loads((Path(__file__).parent / "rfc4491-certificate.json").read_text())
        self.cert = bytes.fromhex(fixture["certificate_der"])
        self.digest = bytes.fromhex(fixture["tbs_digest_hex"])

    def test_catalog_domain_arithmetic(self):
        self.assertEqual([len(self.refs[k]) for k in ("curves", "hash", "cipher")], [6, 2, 5])
        for curve in self.refs["curves"].values():
            p, a, b, q, x, y, h = curve_tuple(curve)
            self.assertTrue(probable_prime(p) and probable_prime(q))
            self.assertNotEqual((4*a*a*a + 27*b*b) % p, 0)
            self.assertEqual((y*y - x*x*x - a*x - b) % p, 0)
            self.assertIsNone(point_mul(q, (x, y), p, a))
            self.assertLessEqual((p + 1 - h*q)**2, 4*p)
        for field in ("hash", "cipher"):
            for table in self.refs[field].values():
                data = table_bytes(table)
                self.assertEqual(len(data), 128)

    def test_exact_matches_preserve_rfc_identifiers(self):
        candidate = {"curve": copy.deepcopy(self.refs["curves"]["1.2.643.2.2.35.1"]),
                     "hash": self.refs["hash"]["1.2.643.2.2.30.1"],
                     "cipher": self.refs["cipher"]["1.2.643.2.2.31.1"]}
        candidate["curve"]["oid"] = "1.2.860.3.15.2.1.2.1.1"
        result = compare(candidate, self.refs)
        self.assertEqual(result["rfc4357_exact_matches"]["curve"],
                         ["1.2.643.2.2.35.1", "1.2.643.2.2.36.0"])
        self.assertEqual(result["rfc4357_exact_matches"]["hash"], ["1.2.643.2.2.30.1"])
        self.assertEqual(result["rfc4357_exact_matches"]["cipher"], ["1.2.643.2.2.31.1"])
        self.assertFalse(result["ozmst_oid_assignment_verified"])
        candidate["curve"]["gx"] = "2"
        self.assertEqual(compare(candidate, self.refs)["rfc4357_exact_matches"]["curve"], [])

    def test_annex_test_curve_reference(self):
        from test_profile_evidence import candidate
        result = compare(candidate(), self.refs)
        self.assertEqual(result["rfc4357_exact_matches"]["curve"], ["1.2.643.2.2.35.0"])
        self.assertEqual(result["rfc4357_exact_matches"]["hash"], [])

    def test_public_certificate_shape_and_signature(self):
        observed = inspect(self.cert, "certificate")
        shape = reference_pki_shape(observed)
        self.assertTrue(shape["spki_octet_string_64"])
        self.assertTrue(shape["key_two_oid_parameters"])
        self.assertTrue(shape["signature_raw_64"])
        self.assertTrue(shape["signature_parameters_absent"])
        self.assertFalse(shape["ozmst_pki_profile_verified"])
        self.assertTrue(verify_reference_self_signature(self.cert, self.digest, self.refs))

    def test_extra_key_parameter_rejected(self):
        observed = inspect(self.cert, "certificate")
        key = observed["public_key"]
        der = bytes.fromhex(key["parameter_der"])
        key["parameter_der"] = (bytes([48, der[1] + 2]) + der[2:] + b"\x05\x00").hex()
        self.assertFalse(reference_pki_shape(observed)["key_two_oid_parameters"])

    def test_reference_signature_and_digest_mutations(self):
        altered_digest = bytes([self.digest[0] ^ 1]) + self.digest[1:]
        self.assertFalse(verify_reference_self_signature(self.cert, altered_digest, self.refs))
        altered_cert = self.cert[:-1] + bytes([self.cert[-1] ^ 1])
        self.assertFalse(verify_reference_self_signature(altered_cert, self.digest, self.refs))
        with self.assertRaises(Invalid):
            verify_reference_self_signature(self.cert, bytes(31), self.refs)


if __name__ == "__main__":
    unittest.main()
