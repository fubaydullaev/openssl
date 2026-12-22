"""Verify the public synthetic CSR/certificate/CMS exchange corpus."""
import argparse
import copy
import json
import unittest
from pathlib import Path

from candidate_pki_search import native_digest
from pki_explicit import extract, verify
from profile_evidence import Invalid
from reference_compare import table_bytes

HERE = Path(__file__).resolve().parent
NATIVE = None


class PKIExchange(unittest.TestCase):
    def setUp(self):
        manifest = json.loads((HERE/"pki-specimens.json").read_text())
        self.profiles = manifest["profiles"]
        self.samples = manifest["specimens"]
        self.objects = {(s["backend"],s["id"]):bytes.fromhex(s["der"]) for s in self.samples}
        self.hashes = {bytes.fromhex(data):bytes.fromhex(digest)
                       for data,digest in (row.split("|") for row in
                                           (HERE/"pki-hash.vec").read_text().splitlines())}

    def digest(self, signed, table):
        expected = self.hashes[signed]
        if NATIVE is not None:
            self.assertEqual(NATIVE(signed,table),expected)
        return expected

    def verify_item(self, sample, data=None, issuer=None, profile=None):
        if data is None:
            data = self.objects[(sample["backend"],sample["id"])]
        if issuer is None and sample["issuer_index"] is not None:
            issuer = self.objects[(sample["backend"],sample["issuer_index"])]
        if profile is None:
            profile = self.profiles[sample["profile"]]
        return verify(data,sample["kind"],profile,self.digest,issuer)

    def test_all_synthetic_objects(self):
        self.assertEqual(len(self.samples),180)
        self.assertEqual(len(self.objects),180)
        self.assertEqual(set(s["backend"] for s in self.samples),
                         {"OpenSSL","Botan","Java","CSharp","libsodium"})
        self.assertEqual(len(self.hashes),36)
        self.assertEqual([sum(s["kind"]==kind for s in self.samples)
                          for kind in ("csr","certificate","cms")],[60,80,40])
        for sample in self.samples:
            self.assertTrue(self.verify_item(sample),sample["id"])

    def test_bad_signature_and_algorithm(self):
        for kind in ("csr","certificate","cms"):
            sample = next(s for s in self.samples if s["kind"]==kind)
            data = self.objects[(sample["backend"],sample["id"])]
            corrupted = data[:-1]+bytes([data[-1]^1])
            self.assertFalse(self.verify_item(sample,corrupted))
            wrong = copy.deepcopy(self.profiles[sample["profile"]])
            wrong["pki"]["signature"]["oid"] = "1.2.3.4"
            with self.assertRaises(Invalid):
                self.verify_item(sample,profile=wrong)

    def test_wrong_issuer_or_signer(self):
        for kind in ("certificate","cms"):
            sample = next(s for s in self.samples if s["kind"]==kind and s["issuer_index"] is not None)
            different = self.objects[(sample["backend"],4)]
            with self.assertRaises(Invalid):
                self.verify_item(sample,issuer=different)

    def test_native_content_mutation(self):
        if NATIVE is None:
            self.skipTest("Native hash adapter optional")
        sample = next(s for s in self.samples if s["kind"]=="cms")
        data = self.objects[(sample["backend"],sample["id"])]
        issuer = self.objects[(sample["backend"],sample["issuer_index"])]
        profile = self.profiles[sample["profile"]]
        signed,_,_,_=extract(data,"cms",profile,issuer)
        changed=data.replace(signed,bytes([signed[0]^1])+signed[1:],1)
        self.assertFalse(verify(changed,"cms",profile,NATIVE,issuer))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--libsodium",type=Path)
    args, rest=parser.parse_known_args()
    if args.libsodium:
        NATIVE=native_digest(args.libsodium,False)
    unittest.main(argv=[__file__]+rest)
