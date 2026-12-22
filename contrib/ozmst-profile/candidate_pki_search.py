"""Find explicit RFC numerical/encoding candidates for a public DER specimen."""
import argparse
import ctypes
import json
from pathlib import Path

from profile_evidence import (BASE, KEY, SIGNATURE, SIGNATURE_SETS, Invalid,
                              bit_payload, children, inspect, point_add,
                              point_mul, positive_integer, require, single)
from reference_compare import catalog, curve_tuple, table_bytes

KEY_OIDS = {KEY, "1.2.860.3.15.1.1.2.1", "1.2.860.1.7.3", "1.2.643.2.2.19"}
SIGNATURE_OIDS = SIGNATURE_SETS | {
    SIGNATURE, BASE + ".1.2.2", "1.2.860.3.15.1.1.2.2.2", "1.2.643.2.2.3"
}
BYTE_ORDERS = ("big", "little")


def binary_encodings(payload):
    if len(payload) == 64:
        yield "raw", payload
    try:
        node = single(payload)
    except Invalid:
        return
    if node[0] == 4 and len(node[1]) == 64:
        yield "octet_string", node[1]


def pairs(payload):
    for encoding, data in binary_encodings(payload):
        for order in BYTE_ORDERS:
            yield encoding, order, (int.from_bytes(data[:32], order),
                                    int.from_bytes(data[32:], order))


def signature_pairs(payload):
    yield from pairs(payload)
    try:
        fields = children(single(payload))
        if len(fields) == 2:
            yield "der_integer_pair", "der", tuple(positive_integer(x) for x in fields)
    except Invalid:
        return


def specimen(data, kind):
    require(data[:1] == b"\x30", "Use the public DER specimen, not a private-key file")
    observed = inspect(data, kind)
    require(observed["public_key"]["oid"] in KEY_OIDS and
            observed["signature"]["oid"] in SIGNATURE_OIDS,
            "Unsupported public specimen algorithm identifiers")
    outer = children(single(data))
    signed = children(outer[0])
    if kind == "csr":
        spki = signed[2]
    else:
        index = int(signed[0][0] == 160)
        require(signed[index + 2][2] == signed[index + 4][2],
                "Only self-issued certificates are supported")
        spki = signed[index + 5]
    return observed, outer[0][2], bit_payload(children(spki)[1]), bit_payload(outer[2])


def search(data, kind, digest_function, references):
    """Return verified combinations only within the supplied RFC reference catalog."""
    observed, signed, public_key, signature = specimen(data, kind)
    digests = {oid: digest_function(signed, table_bytes(table))
               for oid, table in references["hash"].items()}
    require(all(isinstance(x, bytes) and len(x) == 32 for x in digests.values()),
            "Digest adapter must return 32 bytes")
    groups = {}
    for oid, curve in references["curves"].items():
        groups.setdefault(curve_tuple(curve), []).append(oid)
    matches = []
    for (p, a, b, q, gx, gy, _), curve_oids in groups.items():
        for key_encoding, key_endian, coordinates in pairs(public_key):
            for key_order, point in (("xy", coordinates), ("yx", coordinates[::-1])):
                x, y = point
                if not (0 <= x < p and 0 <= y < p and
                        (y*y - x*x*x - a*x - b) % p == 0):
                    continue
                if point_mul(q, point, p, a) is not None:
                    continue
                for sig_encoding, sig_endian, components in signature_pairs(signature):
                    for sig_order, (r, s) in (("rs", components), ("sr", components[::-1])):
                        if not (0 < r < q and 0 < s < q):
                            continue
                        for hash_oid, digest in digests.items():
                            for digest_endian in BYTE_ORDERS:
                                e = int.from_bytes(digest, digest_endian) % q or 1
                                inverse = pow(e, -1, q)
                                value = point_add(point_mul(s*inverse % q, (gx, gy), p, a),
                                                  point_mul(-r*inverse % q, point, p, a), p, a)
                                if value is not None and value[0] % q == r:
                                    matches.append({
                                        "rfc_curve_oids": curve_oids,
                                        "rfc_hash_oid": hash_oid,
                                        "key_encoding": key_encoding,
                                        "key_coordinate_order": key_order,
                                        "key_byte_order": key_endian,
                                        "signature_encoding": sig_encoding,
                                        "signature_component_order": sig_order,
                                        "signature_byte_order": sig_endian,
                                        "digest_integer_order": digest_endian})
    return {"observed": observed, "candidate_matches": matches,
            "production_oid_assignment_verified": False,
            "certificate_trust_verified": False}


def native_digest(library, empty_message_block=None):
    lib = ctypes.CDLL(str(library.resolve()))
    require(empty_message_block is None or type(empty_message_block) is bool,
            "Expected an explicit boolean empty-message policy")
    function = (lib.crypto_hash_ozmst285_alg2 if empty_message_block is None
                else lib.crypto_hash_ozmst285_alg2_ex)
    function.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                         ctypes.c_void_p, ctypes.c_size_t]
    if empty_message_block is not None:
        function.argtypes.append(ctypes.c_int)
    function.restype = ctypes.c_int

    def digest(data, table):
        output = ctypes.create_string_buffer(32)
        args = (output, data, len(data), table, len(table))
        if empty_message_block is not None:
            args += (int(empty_message_block),)
        require(function(*args) == 0, "Native explicit digest failed")
        return output.raw

    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--kind", choices=("csr", "certificate"), required=True)
    parser.add_argument("--libsodium", type=Path, required=True,
                        help="Explicitly built Ozmst-enabled libsodium shared library")
    args = parser.parse_args()
    try:
        result = search(args.sample.read_bytes(), args.kind,
                        native_digest(args.libsodium), catalog(include_tc26=True))
        print(json.dumps(result, indent=2))
    except (Invalid, ValueError, OSError, AttributeError) as exc:
        parser.exit(1, f"Candidate search failed: {exc}\n")


if __name__ == "__main__":
    main()
