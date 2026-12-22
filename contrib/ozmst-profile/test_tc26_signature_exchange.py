"""Check the published synthetic TC26 exchange with independent EC arithmetic."""
import itertools
import unittest
from pathlib import Path

from profile_evidence import point_add, point_mul
from reference_compare import catalog, curve_tuple

HERE = Path(__file__).resolve().parent
PARTICIPANTS = ("OpenSSL", "Botan", "Java", "CSharp", "libsodium")


def verify(curve, public, digest, r, s):
    p, a, _, q, gx, gy, _ = curve
    if not (0 < r < q and 0 < s < q):
        return False
    inverse = pow(digest % q or 1, -1, q)
    point = point_add(point_mul(s*inverse % q, (gx, gy), p, a),
                      point_mul(-r*inverse % q, public, p, a), p, a)
    return point is not None and point[0] % q == r


class TC26Exchange(unittest.TestCase):
    def test_generated_public_test_signatures(self):
        references = catalog(include_tc26=True)
        cases = {}
        selections = set()
        for row in (HERE / "tc26-cases.vec").read_text().splitlines():
            index, label, *values = row.split("|")
            self.assertEqual(int(index), len(cases))
            self.assertEqual(len(values), 11)
            p, a, b, q, h, gx, gy, x, px, py, digest = [int(v, 16) for v in values]
            n = "ABCD".index(label.removeprefix("TC26-")) + 1
            curve = curve_tuple(references["curves"]["1.2.643.7.1.2.1.1."+str(n)])
            self.assertEqual(curve, (p, a, b, q, gx, gy, h))
            self.assertIn(x, (1, 2, q-1))
            self.assertIn(digest, (0, q, (1<<256)-1))
            self.assertNotIn((n, x, digest), selections)
            selections.add((n, x, digest))
            self.assertEqual(point_mul(x, (gx, gy), p, a), (px, py))
            cases[index] = (curve, (px, py), digest)
        self.assertEqual(len(cases), 36)
        self.assertEqual(len(selections), 36)
        seen = set()
        for row in (HERE / "tc26-signatures.vec").read_text().splitlines():
            backend, index, raw_r, raw_s = row.split("|")
            self.assertIn(backend, PARTICIPANTS)
            self.assertNotIn((backend, index), seen)
            self.assertEqual((len(raw_r), len(raw_s)), (64, 64))
            seen.add((backend, index))
            curve, public, digest = cases[index]
            r, s = int(raw_r, 16), int(raw_s, 16)
            self.assertTrue(verify(curve, public, digest, r, s))
            q = curve[3]
            for rr, ss in ((0, s), (r, 0), (q, s), (r, q)):
                self.assertFalse(verify(curve, public, digest, rr, ss))
        self.assertEqual(seen, set(itertools.product(PARTICIPANTS, cases)))


if __name__ == "__main__":
    unittest.main()
