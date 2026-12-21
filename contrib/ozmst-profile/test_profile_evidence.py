"""Synthetic tests. The candidate associations below have no production meaning."""
import copy
import unittest
from profile_evidence import (BASE, KEY, HASH, CIPHER, SIGNATURE,
                              Invalid, inspect, profile_check)


def der(tag, value):
    n = len(value)
    length = bytes([n]) if n < 128 else bytes([128 | ((n.bit_length()+7)//8)]) + n.to_bytes((n.bit_length()+7)//8, "big")
    return bytes([tag]) + length + value


def seq(*values):
    return der(48, b"".join(values))


def encode_oid(name):
    a = list(map(int,name.split(".")))
    parts = [40*a[0]+a[1]] + a[2:]
    out = bytearray()
    for value in parts:
        arc = [value & 127]
        value >>= 7
        while value:
            arc.append(128 | (value & 127))
            value >>= 7
        out.extend(reversed(arc))
    return der(6,bytes(out))


def algorithm(oid, parameters=None):
    return seq(encode_oid(oid),parameters or b"")


def bits(value, unused=0):
    return der(3,bytes([unused])+value)


def csr(keyalg, sigalg, keyvalue, sigvalue):
    return seq(seq(der(2,b"\0"),seq(),seq(keyalg,bits(keyvalue)),der(160,b"")),
               sigalg,bits(sigvalue))


def cert(keyalg,sigalg,keyvalue,sigvalue, inner=None):
    return seq(seq(der(160,der(2,b"\2")),der(2,b"\1"),inner or sigalg,
                   seq(),seq(der(23,b"261201000000Z"),der(23,b"271201000000Z")),seq(),
                   seq(keyalg,bits(keyvalue))),sigalg,bits(sigvalue))


# Deliberately artificial association; Annex B arithmetic curve and identity
# rows are TEST inputs, not national parameter-A or signature mappings.
def candidate():
    curve={"oid":KEY+".1","p":"8000000000000000000000000000000000000000000000000000000000000431",
           "a":"7","b":"5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e",
           "q":"8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3",
           "h":1,"gx":"2","gy":"08e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8"}
    return {"source":{"authority":"SYNTHETIC TEST ONLY","document":"test fixture",
                       "reference":"no approval"},
            "curve":curve,"hash":{"oid":HASH+".0","sbox_hex":bytes(range(16)).hex()*8},
            "cipher":{"oid":CIPHER+".0","sbox_hex":bytes(range(16)).hex()*8},
            "signature_profile_oid":SIGNATURE+".1",
            "pki":{"public_key":{"oid":KEY,"parameter_der":seq(encode_oid(KEY+".1")).hex(),
                                 "encoding":"octet_string","payload_bytes":64},
                   "signature":{"oid":SIGNATURE,"parameter_der":None,
                                "encoding":"raw","payload_bytes":64}}}


class TestEvidence(unittest.TestCase):
    def setUp(self):
        self.profile=candidate()
        keyalg=algorithm(KEY,seq(encode_oid(KEY+".1")))
        sigalg=algorithm(SIGNATURE)
        self.sample=csr(keyalg,sigalg,der(4,bytes(64)),bytes(64))
        self.certificate=cert(keyalg,sigalg,der(4,bytes(64)),bytes(64))
        self.observed=inspect(self.sample,"csr")

    def test_synthetic_parameter_and_encoding(self):
        for data,kind in ((self.sample,"csr"),(self.certificate,"certificate")):
            result=profile_check(self.profile,inspect(data,kind))
            self.assertTrue(result["sample_encoding_matches"])
            self.assertTrue(result["hash_rows_are_permutations"])
            self.assertFalse(result["production_profile_approved"])
            self.assertFalse(result["authority_verified"])

    def test_parameters_absent_and_null_are_distinct(self):
        bad=copy.deepcopy(self.profile)
        bad["pki"]["signature"]["parameter_der"]="0500"
        with self.assertRaises(Invalid):
            profile_check(bad,self.observed)

    def test_wrapper_and_lengths_are_explicit(self):
        for encoding,width in (("raw",64),("octet_string",63)):
            bad=copy.deepcopy(self.profile)
            bad["pki"]["public_key"].update(encoding=encoding,payload_bytes=width)
            with self.assertRaises(Invalid):
                profile_check(bad,self.observed)

    def test_curve_and_table_failures(self):
        for mutate in (
            lambda p:p["curve"].update(gx="3"),
            lambda p:p["curve"].update(h=4),
            lambda p:p["curve"].update(p="f"*64),
            lambda p:p["hash"].update(sbox_hex="10"*128),
            lambda p:p["hash"].update(oid=HASH+".9"),
            lambda p:p.update(signature_profile_oid="1.2.3"),
        ):
            bad=copy.deepcopy(self.profile);mutate(bad)
            with self.assertRaises(Invalid):
                profile_check(bad)

    def test_named_signature_profile_mismatch(self):
        bad=copy.deepcopy(self.profile)
        bad["pki"]["signature"]["oid"]=SIGNATURE+".2"
        with self.assertRaises(Invalid):
            profile_check(bad)

    def test_malformed_der_and_certificate_signature_mismatch(self):
        for data in (self.sample[:-1],self.sample+b"\x00",b"\x30\x80\x00\x00"):
            with self.assertRaises(Invalid):
                inspect(data,"csr")
        cert_bad=cert(algorithm(KEY),algorithm(SIGNATURE),bytes(64),bytes(64),
                      inner=algorithm(SIGNATURE,der(5,b"")))
        with self.assertRaises(Invalid):
            inspect(cert_bad,"certificate")

    def test_integer_pair_shape(self):
        profile=copy.deepcopy(self.profile)
        profile["pki"]["signature"]={"oid":SIGNATURE,"parameter_der":None,
                                     "encoding":"der_integer_pair","integer_bytes":32}
        sample=csr(algorithm(KEY,seq(encode_oid(KEY+".1"))),algorithm(SIGNATURE),
                   der(4,bytes(64)),seq(der(2,b"\1"),der(2,b"\0\x80")))
        self.assertTrue(profile_check(profile,inspect(sample,"csr"))["sample_encoding_matches"])
        sample=csr(algorithm(KEY,seq(encode_oid(KEY+".1"))),algorithm(SIGNATURE),
                   der(4,bytes(64)),seq(der(2,b"\0\1"),der(2,b"\2")))
        with self.assertRaises(Invalid):
            profile_check(profile,inspect(sample,"csr"))


if __name__=="__main__":
    unittest.main()
