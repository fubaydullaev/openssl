"""Public TC26 references and original OID alias identities."""
import unittest
from pathlib import Path
import json

from profile_evidence import KEY, curve_check, point_mul
from reference_compare import catalog, compare, curve_tuple
from candidate_pki_search import search


class TestTc26(unittest.TestCase):
    def setUp(self):
        self.refs = catalog(include_tc26=True)
        self.prefix = "1.2.643.7.1.2.1.1."

    def test_reference_domains(self):
        self.assertEqual(len(self.refs["curves"]), 10)
        self.assertEqual(len({curve_tuple(c) for c in self.refs["curves"].values()}), 5)
        for i in range(1, 5):
            ref = self.refs["curves"][self.prefix + str(i)]
            curve = dict(ref, oid=KEY+".1")
            curve_check(curve)
            p, a, b, q, x, y, h = curve_tuple(curve)
            self.assertIsNone(point_mul(q, (x, y), p, a))
            self.assertEqual((p+1-h*q)**2 <= 4*p, True)

    def test_original_oid_aliases(self):
        for i, old in enumerate(("35.1","35.2","35.3"), 2):
            self.assertEqual(curve_tuple(self.refs["curves"][self.prefix+str(i)]),
                             curve_tuple(self.refs["curves"]["1.2.643.2.2."+old]))
        candidate = self.refs["curves"][self.prefix+"1"]
        result = compare({"curve": candidate}, self.refs)
        self.assertEqual(result["rfc4357_exact_matches"]["curve"], [])
        self.assertEqual(result["tc26_exact_curve_matches"], [self.prefix+"1"])
        self.assertFalse(result["ozmst_oid_assignment_verified"])

    def test_expanded_pkcs10_search_preserves_identity(self):
        fixture = json.loads((Path(__file__).parent/"synthetic-ozmst-csr.json").read_text())
        def digest(data, table):
            self.assertEqual(data.hex(), fixture["request_info_der"])
            for oid, value in self.refs["hash"].items():
                if table.hex() == value["sbox_hex"]:
                    return bytes.fromhex(fixture["digests"][oid])
            self.fail("Unexpected table")
        result = search(bytes.fromhex(fixture["csr_der"]), "csr", digest, self.refs)
        self.assertEqual(len(result["candidate_matches"]), 1)
        self.assertEqual(result["candidate_matches"][0]["rfc_curve_oids"],
                         ["1.2.643.2.2.35.1","1.2.643.2.2.36.0", self.prefix+"2"])
        self.assertFalse(result["production_oid_assignment_verified"])


if __name__ == "__main__":
    unittest.main()
