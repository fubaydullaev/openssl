"""Exercise CMS attributes, detached content, encrypted containers and bounded chains."""
import argparse
import json
import os
import unittest
from datetime import datetime, timezone
from pathlib import Path

from candidate_pki_search import native_digest
from pki_explicit import verify, extract
from pki_chain import verify_chain
from pki_key_containers import aes_backend, pkcs8, read_pkcs8, decrypt_pkcs8, read_pfx
from profile_evidence import Invalid

HERE=Path(__file__).resolve().parent
DIGEST=AES=None
AT=datetime(2026,12,22,tzinfo=timezone.utc)


class ExtendedPKI(unittest.TestCase):
    def setUp(self):
        self.manifest=json.loads((HERE/"extended-specimens.json").read_text())
        self.profiles=self.manifest["profiles"]
        self.specimens=self.manifest["specimens"]
        self.objects={(item["backend"],item["id"]):bytes.fromhex(item["der"]) for item in self.specimens}

    def chain(self,backend,i):
        return [self.objects[(backend,j)] for j in (i,i-1,i-2)]

    def test_all_extended_signatures(self):
        self.assertEqual(len(self.objects),180)
        self.assertEqual(len(self.specimens),180)
        self.assertEqual(sum(s["kind"]=="certificate" for s in self.specimens),60)
        self.assertEqual(sum(s["kind"]=="cms" and s["external"] is not None for s in self.specimens),60)
        for item in self.specimens:
            der=self.objects[(item["backend"],item["id"])]
            issuer=self.objects.get((item["backend"],item["issuer_index"]))
            external=bytes.fromhex(item["external"]) if item["external"] is not None else None
            profile=self.profiles[item["profile"]]
            self.assertTrue(verify(der,item["kind"],profile,DIGEST,issuer,external))

    def test_chain_and_validity(self):
        for entry in self.manifest["keybags"]:
            chain=self.chain(entry["backend"],entry["leaf_index"])
            prof=self.profiles[entry["profile"]]
            self.assertTrue(verify_chain(chain,chain[-1],prof,DIGEST,AT))
        chain=self.chain(self.manifest["keybags"][0]["backend"],2)
        prof=self.profiles[self.manifest["keybags"][0]["profile"]]
        with self.assertRaisesRegex(Invalid,"Untrusted"):
            verify_chain(chain,chain[1],prof,DIGEST,AT)
        with self.assertRaisesRegex(Invalid,"validity"):
            verify_chain(chain,chain[-1],prof,DIGEST,datetime(2030,1,1,tzinfo=timezone.utc))
        root=chain[-1].replace(b"\x01\x01\xff\x02\x01\x01",b"\x01\x01\xff\x02\x01\x00",1)
        self.assertNotEqual(root,chain[-1])
        with self.assertRaisesRegex(Invalid,"path length"):
            verify_chain(chain[:-1]+[root],root,prof,DIGEST,AT)
        from test_profile_evidence import encode_oid
        unknown=chain[-1].replace(encode_oid("2.5.29.19"),encode_oid("2.5.29.99"),1)
        self.assertNotEqual(unknown,chain[-1])
        with self.assertRaisesRegex(Invalid,"Unsupported critical"):
            verify_chain(chain[:-1]+[unknown],unknown,prof,DIGEST,AT)

    def test_pkcs8_and_pfx(self):
        self.assertEqual(len(self.manifest["keybags"]),20)
        for entry in self.manifest["keybags"]:
            prof=self.profiles[entry["profile"]]
            clear=bytes.fromhex(entry["pkcs8"])
            encrypted=bytes.fromhex(entry["encrypted_pkcs8"])
            pfx=bytes.fromhex(entry["pfx"])
            chain=self.chain(entry["backend"],entry["leaf_index"])
            password=self.manifest["password"]
            self.assertEqual(read_pkcs8(clear,prof),3)
            self.assertEqual(decrypt_pkcs8(encrypted,password,AES),clear)
            self.assertEqual(read_pfx(pfx,password,AES,prof),(3,chain))

    def test_key_and_mac_rejections(self):
        entry=self.manifest["keybags"][0]
        prof=self.profiles[entry["profile"]]
        pfx=bytes.fromhex(entry["pfx"])
        password=self.manifest["password"]
        with self.assertRaisesRegex(Invalid,"MAC mismatch"):
            read_pfx(pfx,"wrong password",AES,prof)
        bad=pfx[:-1]+bytes([pfx[-1]^1])
        with self.assertRaises(Invalid):
            read_pfx(bad,password,AES,prof)
        with self.assertRaises(Invalid):
            pkcs8(prof,0)

    def test_detached_content_and_signed_attributes(self):
        samples=[s for s in self.specimens if s["kind"]=="cms" and s["external"] is not None]
        for item in samples:
            der=self.objects[(item["backend"],item["id"])]
            issuer=self.objects[(item["backend"],item["issuer_index"])]
            external=bytes.fromhex(item["external"])
            prof=self.profiles[item["profile"]]
            with self.assertRaisesRegex(Invalid,"Detached content"):
                verify(der,"cms",prof,DIGEST,issuer)
            bad=bytes([external[0]^1])+external[1:]
            try:
                self.assertFalse(verify(der,"cms",prof,DIGEST,issuer,bad))
            except Invalid as error:
                self.assertIn("digest mismatch",str(error))

    def test_attached_content_and_signed_attr_order(self):
        item=next(s for s in self.specimens if s["kind"]=="cms" and s["id"]%9==5)
        der=self.objects[(item["backend"],item["id"])]
        issuer=self.objects[(item["backend"],item["issuer_index"])]
        prof=self.profiles[item["profile"]]
        signed,_,_,_=extract(der,"cms",prof,issuer,None,DIGEST)
        content=b"Public synthetic extended CMS 1-2"
        self.assertIn(content,der)
        changed=der.replace(content,b"X"+content[1:],1)
        with self.assertRaisesRegex(Invalid,"digest mismatch"):
            verify(changed,"cms",prof,DIGEST,issuer)
        from profile_evidence import children,single
        attrs=children(single(signed),49)
        reordered=bytes([160])+signed[1:2]+b"".join(x[2] for x in reversed(attrs))
        old=bytes([160])+signed[1:]
        self.assertIn(old,der)
        with self.assertRaisesRegex(Invalid,"attribute order"):
            verify(der.replace(old,reordered,1),"cms",prof,DIGEST,issuer)


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--digest",type=Path,required=True)
    ap.add_argument("--aes",type=Path,required=True)
    ap.add_argument("--botan-bridge",action="store_true")
    ap.add_argument("--runtime-dir",type=Path)
    args,rest=ap.parse_known_args()
    DIGEST=native_digest(args.digest,False)
    if args.runtime_dir is not None:
        with os.add_dll_directory(str(args.runtime_dir.resolve())):
            AES=aes_backend(args.aes,args.botan_bridge)
    else:
        AES=aes_backend(args.aes,args.botan_bridge)
    unittest.main(argv=[__file__]+rest)
