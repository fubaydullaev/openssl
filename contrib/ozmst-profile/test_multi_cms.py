"""Validate public multi-signer CMS fixtures and fail-closed revocation."""
import argparse
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from candidate_pki_search import native_digest
from pki_multisigner import verify_signed_data, unpack, verify_crl
from profile_evidence import Invalid
from test_profile_evidence import der, seq, encode_oid

AT=datetime(2026,12,22,tzinfo=timezone.utc)
HERE=Path(__file__).resolve().parent
DIGEST=None

class MultiCMS(unittest.TestCase):
    def test_groups(self):
        manifest=json.loads((HERE/'multi-specimens.json').read_text())
        self.assertEqual(len(manifest['groups']),20)
        for sample in manifest['groups']:
            with self.subTest(backend=sample['backend'],profile=sample['profile']):
                profile=manifest['profiles'][sample['profile']]
                certs=list(map(bytes.fromhex,sample['certs']))
                args=([profile],[certs[0]],DIGEST,AT)
                attached=bytes.fromhex(sample['attached'])
                detached=bytes.fromhex(sample['detached'])
                content=bytes.fromhex(sample['content'])
                self.assertEqual(verify_signed_data(attached,*args),2)
                self.assertEqual(verify_signed_data(detached,*args,content),2)
                with self.assertRaisesRegex(Invalid,'Certificate revoked'):
                    verify_signed_data(bytes.fromhex(sample['revoked']),*args)
                with self.assertRaises(Invalid):
                    verify_signed_data(detached,*args,content+b'!')
                with self.assertRaises(Invalid):
                    verify_signed_data(attached,[profile],[],DIGEST,AT)
                fields,_,_,_,infos=unpack(attached)
                duplicate=seq(encode_oid('1.2.840.113549.1.7.2'),der(160,seq(*(f[2] for f in fields[:5]),der(49,infos[0][2]*2))))
                with self.assertRaisesRegex(Invalid,'Duplicate signer'):
                    verify_signed_data(duplicate,*args)
                crl=bytes.fromhex(sample['crls'][0])
                with self.assertRaisesRegex(Invalid,'signature invalid'):
                    verify_crl(crl[:-1]+bytes([crl[-1]^1]),certs[0],profile,DIGEST,AT)
                with self.assertRaisesRegex(Invalid,'validity'):
                    verify_crl(crl,certs[0],profile,DIGEST,datetime(2027,1,1,tzinfo=timezone.utc))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--digest',type=Path,required=True)
    args,remaining=parser.parse_known_args()
    DIGEST=native_digest(args.digest,False)
    unittest.main(argv=[__file__]+remaining)
