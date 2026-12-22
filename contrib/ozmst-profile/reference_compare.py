"""Compare explicit Ozmst candidate parameters with public GOST RFC references."""
import argparse
import json
from pathlib import Path

from profile_evidence import (Invalid, bit_payload, children,
                              hex_integer, inspect, point_add, point_mul,
                              require, single)

HERE = Path(__file__).resolve().parent
CURVE_FIELDS = ("p", "a", "b", "q", "gx", "gy")


def catalog(include_tc26=False):
    result = json.loads((HERE / "rfc4357-reference.json").read_text(encoding="utf8"))
    if include_tc26:
        extra = json.loads((HERE / "tc26-reference.json").read_text(encoding="utf8"))
        result["curves"].update(extra["curves"])
        for oid, source_oid in extra["aliases"].items():
            curve = result["curves"][source_oid].copy()
            curve["name"] = "id-tc26-gost-3410-2012-256-paramSet" + "BCD"[int(oid[-1]) - 2]
            result["curves"][oid] = curve
    return result


def curve_tuple(curve):
    h = curve["h"]
    require(type(h) is int and h > 0, "Invalid cofactor")
    return tuple(hex_integer(curve[field]) for field in CURVE_FIELDS) + (h,)


def table_bytes(table):
    data = bytes.fromhex(table["sbox_hex"])
    require(len(data) == 128 and all(n <= 15 for n in data),
            "Expected a 128-byte K1..K8 substitution table")
    return data


def compare(profile, references):
    """Return numerical matches under their original RFC OIDs only."""
    curve = curve_tuple(profile["curve"])
    curve_matches = [oid for oid, value in references["curves"].items()
                     if curve_tuple(value) == curve]
    matches = {"curve": [oid for oid in curve_matches if oid.startswith("1.2.643.2.2.")]}
    for field in ("hash", "cipher"):
        if field in profile:
            table = table_bytes(profile[field])
            matches[field] = [oid for oid, value in references[field].items()
                              if table_bytes(value) == table]
    return {"rfc4357_exact_matches": matches,
            "tc26_exact_curve_matches": [oid for oid in curve_matches if oid.startswith("1.2.643.7.")],
            "ozmst_oid_assignment_verified": False}


def reference_pki_shape(observed):
    """Compare structural properties with RFC 4491 section 2, not identity."""
    key = observed["public_key"]
    sig = observed["signature"]
    two_oids = False
    if key["parameter_shape"] == "sequence":
        fields = children(single(bytes.fromhex(key["parameter_der"])))
        two_oids = len(fields) == 2 and all(node[0] == 6 for node in fields)
    return {"spki_octet_string_64": key["payload"]["octet_string_candidate_bytes"] == 64,
            "key_two_oid_parameters": two_oids,
            "signature_raw_64": sig["payload"]["bit_string_bytes"] == 64,
            "signature_parameters_absent": sig["parameter_shape"] == "absent",
            "coordinate_and_signature_byte_order_verified": False,
            "ozmst_pki_profile_verified": False}


def verify_reference_self_signature(der, digest, references):
    """Test original RFC 4491 GOST 2001 self-issued certificate arithmetic.

    The digest must be separately calculated over TBSCertificate. This
    performs no certificate trust, validity, policy or Ozmst OID validation.
    """
    require(len(digest) == 32, "Expected 32-byte prehash")
    observed = inspect(der, "certificate")
    key, sig = observed["public_key"], observed["signature"]
    require(key["oid"] == "1.2.643.2.2.19" and sig["oid"] == "1.2.643.2.2.3",
            "Only original GOST 2001 reference identifiers are supported")
    require(sig["parameter_shape"] == "absent" and key["parameter_shape"] == "sequence",
            "Unexpected RFC AlgorithmIdentifier parameters")
    ids = key["parameter_oids"]
    require(len(ids) == 2 and ids[0] in references["curves"] and ids[1] in references["hash"],
            "Unknown RFC parameter pair")
    outer = children(single(der))
    fields = children(outer[0])
    i = int(fields[0][0] == 160)
    require(fields[i + 2][2] == fields[i + 4][2], "Certificate is not self-issued")
    spki = children(fields[i + 5])
    params = children(children(spki[0])[1])
    require(len(params) == 2 and all(item[0] == 6 for item in params),
            "Expected exactly two parameter OIDs")
    wrapped_key = single(bit_payload(spki[1]))
    signature = bit_payload(outer[2])
    require(wrapped_key[0] == 4 and len(wrapped_key[1]) == len(signature) == 64,
            "Invalid RFC key or signature encoding")
    x, y = (int.from_bytes(wrapped_key[1][i:i + 32], "little") for i in (0, 32))
    s, r = (int.from_bytes(signature[i:i + 32], "big") for i in (0, 32))
    p, a, b, q, gx, gy, _ = curve_tuple(references["curves"][ids[0]])
    require(0 <= x < p and 0 <= y < p and (y*y - x*x*x - a*x - b) % p == 0,
            "Public key outside curve")
    require(point_mul(q, (x, y), p, a) is None, "Public key outside subgroup")
    require(0 < r < q and 0 < s < q, "Signature scalar outside subgroup")
    e = int.from_bytes(digest, "little") % q or 1
    inverse = pow(e, -1, q)
    point = point_add(point_mul(s * inverse % q, (gx, gy), p, a),
                      point_mul(-r * inverse % q, (x, y), p, a), p, a)
    return point is not None and point[0] % q == r


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--sample", type=Path)
    parser.add_argument("--kind", choices=("csr", "certificate"))
    args = parser.parse_args()
    if not (args.profile or args.sample) or bool(args.sample) != bool(args.kind):
        parser.error("Supply --profile and/or --sample with --kind")
    try:
        result = {}
        if args.profile:
            result.update(compare(json.loads(args.profile.read_text(encoding="utf8")), catalog(include_tc26=True)))
        if args.sample:
            result["rfc4491_shape"] = reference_pki_shape(inspect(args.sample.read_bytes(), args.kind))
        print(json.dumps(result, indent=2))
    except (Invalid, KeyError, TypeError, ValueError, OSError) as exc:
        parser.exit(1, f"Reference comparison failed: {exc}\n")


if __name__ == "__main__":
    main()
