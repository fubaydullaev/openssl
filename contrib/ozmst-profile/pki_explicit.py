"""Verify a narrow test-only PKI profile with explicit numerical parameters."""
from profile_evidence import (Invalid, algorithm, bit_payload, children, inspect, oid,
                              point_add, point_mul, require, single)
from reference_compare import curve_tuple, table_bytes

DATA = "1.2.840.113549.1.7.1"
SIGNED_DATA = "1.2.840.113549.1.7.2"


def certificate_fields(data):
    inspect(data, "certificate")
    outer = children(single(data))
    fields = children(outer[0])
    start = int(fields[0][0] == 160)
    return {"serial": fields[start][2], "issuer": fields[start+2][2],
            "subject": fields[start+4][2], "spki": fields[start+5],
            "signed": outer[0][2], "sigalg": algorithm(outer[1]),
            "signature": bit_payload(outer[2])}


def matches_algorithm(observed, expected):
    require(observed["oid"] == expected["oid"] and
            observed["parameter_der"] == expected["parameter_der"],
            "AlgorithmIdentifier differs from explicit test profile")


def extract(data, kind, profile, issuer=None):
    """Extract signed DER/content, signature and signer SPKI; never establish trust."""
    require(len(data) <= 1024 * 1024, "Public specimen too large")
    if kind == "csr":
        inspect(data, "csr")
        outer = children(single(data))
        signed = outer[0][2]
        spki = children(outer[0])[2]
        sigalg, signature = algorithm(outer[1]), bit_payload(outer[2])
    elif kind == "certificate":
        cert = certificate_fields(data)
        signer = certificate_fields(issuer) if issuer is not None else cert
        require(cert["issuer"] == signer["subject"], "Certificate issuer name differs")
        signed, spki = cert["signed"], signer["spki"]
        sigalg, signature = cert["sigalg"], cert["signature"]
    elif kind == "cms":
        require(issuer is not None, "Supply the signer certificate")
        signer = certificate_fields(issuer)
        outer = children(single(data))
        require(len(outer) == 2 and oid(outer[0]) == SIGNED_DATA, "Expected CMS SignedData")
        wrapped = children(outer[1], 160)
        require(len(wrapped) == 1, "Malformed SignedData wrapper")
        fields = children(wrapped[0])
        require(len(fields) == 4 and fields[0][:2] == (2, b"\1"),
                "Expected one simple version-1 SignedData object")
        digests = children(fields[1], 49)
        require(len(digests) == 1, "Exactly one digest algorithm required")
        matches_algorithm(algorithm(digests[0]), profile["pki"]["digest"])
        encapsulated = children(fields[2])
        require(len(encapsulated) == 2 and oid(encapsulated[0]) == DATA,
                "Expected attached id-data content")
        content = children(encapsulated[1], 160)
        require(len(content) == 1 and content[0][0] == 4, "Expected primitive OCTET STRING")
        signed = content[0][1]
        infos = children(fields[3], 49)
        require(len(infos) == 1, "Exactly one signer required")
        info = children(infos[0])
        require(len(info) == 5 and info[0][:2] == (2, b"\1") and info[4][0] == 4,
                "Expected direct signature without signed attributes")
        sid = children(info[1])
        require(len(sid) == 2 and sid[0][2] == signer["issuer"] and sid[1][2] == signer["serial"],
                "CMS issuer-and-serial differs from supplied signer")
        matches_algorithm(algorithm(info[2]), profile["pki"]["digest"])
        spki = signer["spki"]
        sigalg, signature = algorithm(info[3]), info[4][1]
    else:
        raise Invalid("Unsupported specimen type")
    matches_algorithm(sigalg, profile["pki"]["signature"])
    key = children(spki)
    require(len(key) == 2, "Malformed signer SPKI")
    matches_algorithm(algorithm(key[0]), profile["pki"]["public_key"])
    public = bit_payload(key[1])
    if profile["pki"]["public_key"]["encoding"] == "octet_string":
        wrapped = single(public)
        require(wrapped[0] == 4, "Expected wrapped public key")
        public = wrapped[1]
    else:
        require(profile["pki"]["public_key"]["encoding"] == "raw", "Unknown key encoding")
    require(len(public) == 64 and len(signature) == 64, "Expected two fixed-width components")
    require(profile["pki"]["signature"]["encoding"] == "sr_big" and
            profile["pki"]["public_key"]["byte_order"] == "little" and
            profile["pki"]["digest"]["integer_order"] == "little", "Unsupported test encoding")
    x, y = (int.from_bytes(public[i:i+32], "little") for i in (0, 32))
    s, r = (int.from_bytes(signature[i:i+32], "big") for i in (0, 32))
    return signed, (x, y), r, s


def verify(data, kind, profile, digest_function, issuer=None):
    signed, public, r, s = extract(data, kind, profile, issuer)
    p, a, b, q, gx, gy, _ = curve_tuple(profile["curve"])
    x, y = public
    require(0 <= x < p and 0 <= y < p and (y*y-x*x*x-a*x-b) % p == 0 and
            point_mul(q, public, p, a) is None, "Signer key outside subgroup")
    if not (0 < r < q and 0 < s < q):
        return False
    digest = digest_function(signed, table_bytes(profile["hash"]))
    require(isinstance(digest, bytes) and len(digest) == 32, "Expected 32-byte digest")
    e = int.from_bytes(digest, "little") % q or 1
    inv = pow(e, -1, q)
    value = point_add(point_mul(s*inv % q, (gx, gy), p, a),
                      point_mul(-r*inv % q, public, p, a), p, a)
    return value is not None and value[0] % q == r
