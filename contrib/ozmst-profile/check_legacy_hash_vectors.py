"""Check pinned public ImzoKit hash vector data against explicit RFC tables."""
import argparse
import json
from pathlib import Path

from candidate_pki_search import native_digest
from reference_compare import catalog, table_bytes


def check(source, digest, references):
    vectors = json.loads(source.read_text(encoding="utf8"))
    cases = [(v["text"].encode("utf8"), v["hash"]) for v in vectors["text"]]
    for vector in vectors["bytes"]:
        if vector["generator"] != "i => (i * 31 + 7) & 0xff":
            raise ValueError("Unknown byte-vector generator")
        cases.append((bytes((i * 31 + 7) & 255 for i in range(vector["length"])),
                      vector["hash"]))
    unicode_vector = vectors["utf8VsOfficialWebJs"]
    cases.append((unicode_vector["text"].encode("utf8"), unicode_vector["utf8Hash"]))
    result = {}
    for oid, table in references["hash"].items():
        mismatches = []
        for index, (message, expected) in enumerate(cases):
            actual = digest(message, table_bytes(table)).hex()
            if actual != expected:
                mismatches.append({"case": index, "bytes": len(message),
                                   "expected": expected, "actual": actual})
        result[oid] = {"matched": len(cases) - len(mismatches),
                       "total": len(cases), "mismatches": mismatches}
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--libsodium", type=Path, required=True)
    parser.add_argument("--legacy-empty", action="store_true",
                        help="Select the explicit two-trailer empty-input rule")
    args = parser.parse_args()
    print(json.dumps(check(args.vectors, native_digest(args.libsodium, False if args.legacy_empty else None), catalog()), indent=2))
