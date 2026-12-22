"""Public direct CRL fixtures, including genuine signed v1 and delta CRLs."""
import argparse
import ctypes
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from candidate_pki_search import native_digest
from pki_multisigner import parse_crl, verify_crl, merge_crls, check_revocation
from prepare_pki_exchange import alg, integer
from profile_evidence import Invalid, single
from reference_compare import curve_tuple, table_bytes
from test_profile_evidence import der, seq, encode_oid, bits

HERE = Path(__file__).resolve().parent
AT = datetime(2026, 12, 22, tzinfo=timezone.utc)
DIGEST = SIGNER = None


def extension(identifier, value, critical=False):
    return seq(encode_oid(identifier), der(1, b"\xff") if critical else b"", der(4, value))


def sign_crl(profile, issuer, scalar, version=True, number=None, base=None, reason=None,
             serial=301, aki=b"public fixture key", extra=b""):
    p, a, b, q, gx, gy, h = curve_tuple(profile["curve"])
    encode = lambda v: v.to_bytes(32, "big")
    domain = SIGNER.crypto_ozmst286_alg2_domain_new(encode(p), encode(a), encode(b), encode(q),
                                                  h, encode(gx), encode(gy))
    if not domain:
        raise RuntimeError("Invalid test domain")
    entries = b""
    if reason is not None:
        entry_ext = seq(extension("2.5.29.21", der(10, bytes([reason])))) if version else b""
        entries = seq(seq(integer(serial), der(23, b"261220000000Z"), entry_ext))
    ext = b""
    if number is not None:
        ext += extension("2.5.29.20", integer(number))
    if base is not None:
        ext += extension("2.5.29.27", integer(base), True)
    if number is not None:
        ext += extension("2.5.29.35", seq(der(128, aki)))
    ext += extra
    algorithm = alg(profile["pki"]["signature"])
    tbs = seq(integer(1) if version else b"", algorithm, issuer,
              der(23,b"261221000000Z"), der(23,b"261231000000Z"), entries,
              der(160,seq(ext)) if ext else b"")
    digest = DIGEST(tbs,table_bytes(profile["hash"]))[::-1]
    signature = ctypes.create_string_buffer(64)
    try:
        if SIGNER.crypto_ozmst286_alg2_sign(domain,digest,encode(scalar),signature) != 1:
            raise RuntimeError("Test signature failed")
    finally:
        SIGNER.crypto_ozmst286_alg2_domain_free(domain)
    r,s = signature.raw[:32],signature.raw[32:]
    return seq(tbs,algorithm,bits(s+r))


class CRLFormats(unittest.TestCase):
    def test_signed_formats(self):
        from pki_explicit import certificate_fields
        manifest=json.loads((HERE/"multi-specimens.json").read_text())
        for group in manifest["groups"]:
            profile=manifest["profiles"][group["profile"]]
            root,ca,leaf,_=map(bytes.fromhex,group["certs"])
            issuer=certificate_fields(ca)["subject"]
            serial=int.from_bytes(single(certificate_fields(leaf)["serial"])[1],"big")
            root_crl=bytes.fromhex(group["crls"][0])
            v1=sign_crl(profile,issuer,2,version=False)
            base=sign_crl(profile,issuer,2,number=10,reason=6,serial=serial)
            delta=sign_crl(profile,issuer,2,number=11,base=10,reason=8,serial=serial)
            revoke=sign_crl(profile,issuer,2,number=11,base=10,reason=1,serial=serial)
            args=(profile,DIGEST,AT)
            self.assertIsNone(verify_crl(v1,ca,*args)["number"])
            check_revocation([leaf,ca,root],[root_crl,v1],*args)
            self.assertIn(serial,verify_crl(base,ca,*args)["revoked"])
            check_revocation([leaf,ca,root],[root_crl,base,delta],*args)
            with self.assertRaisesRegex(Invalid,"Certificate revoked"):
                check_revocation([leaf,ca,root],[root_crl,base,revoke],*args)
            incompatible=sign_crl(profile,issuer,2,number=12,base=11,reason=8,serial=serial)
            with self.assertRaisesRegex(Invalid,"Incompatible"):
                check_revocation([leaf,ca,root],[root_crl,base,incompatible],*args)
            zero=sign_crl(profile,issuer,2,number=0)
            self.assertEqual(verify_crl(zero,ca,*args)["number"],0)
            permanent=sign_crl(profile,issuer,2,number=10,reason=1,serial=serial)
            with self.assertRaisesRegex(Invalid,"permanent revocation"):
                check_revocation([leaf,ca,root],[root_crl,permanent,delta],*args)
            wrong_aki=sign_crl(profile,issuer,2,number=11,base=10,reason=8,serial=serial,aki=b"other")
            with self.assertRaisesRegex(Invalid,"Incompatible"):
                check_revocation([leaf,ca,root],[root_crl,base,wrong_aki],*args)
            with self.assertRaisesRegex(Invalid,"Missing or ambiguous"):
                check_revocation([leaf,ca,root],[root_crl,delta],*args)
            scoped=sign_crl(profile,issuer,2,number=10,extra=extension("2.5.29.28",seq(der(132,b"\xff")),True))
            with self.assertRaisesRegex(Invalid,"Unsupported CRL scope"):
                verify_crl(scoped,ca,*args)
            tampered=delta[:-1]+bytes([delta[-1]^1])
            with self.assertRaisesRegex(Invalid,"signature invalid"):
                verify_crl(tampered,ca,*args)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--digest",type=Path,required=True)
    parser.add_argument("--signer",type=Path,required=True)
    args,remaining=parser.parse_known_args()
    DIGEST=native_digest(args.digest,False)
    SIGNER=ctypes.CDLL(str(args.signer.resolve()))
    SIGNER.crypto_ozmst286_alg2_domain_new.argtypes=[ctypes.c_void_p]*4+[ctypes.c_uint]+[ctypes.c_void_p]*2
    SIGNER.crypto_ozmst286_alg2_domain_new.restype=ctypes.c_void_p
    SIGNER.crypto_ozmst286_alg2_domain_free.argtypes=[ctypes.c_void_p]
    SIGNER.crypto_ozmst286_alg2_domain_free.restype=None
    SIGNER.crypto_ozmst286_alg2_sign.argtypes=[ctypes.c_void_p]*4
    SIGNER.crypto_ozmst286_alg2_sign.restype=ctypes.c_int
    unittest.main(argv=[__file__]+remaining)
