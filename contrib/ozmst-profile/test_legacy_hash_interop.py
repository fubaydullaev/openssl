"""Run the same public legacy byte-input fixture with the explicit native API."""
import argparse
from pathlib import Path

from candidate_pki_search import native_digest
from reference_compare import catalog, table_bytes


def check(library, vectors, expected_count=11):
    table = table_bytes(catalog()["hash"]["1.2.643.2.2.30.1"])
    legacy = native_digest(library, False)
    original = native_digest(library, True)
    count = 0
    for line in vectors.read_text(encoding="ascii").splitlines():
        if line.startswith("#"):
            continue
        data, expected = line.split("|")
        msg = (bytes((31*i+7) & 255 for i in range(100000))
               if data == "pattern:100000" else bytes.fromhex(data))
        prior = ("3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8"
                 if not msg else expected)
        if legacy(msg, table).hex() != expected or original(msg, table).hex() != prior:
            raise ValueError(f"Digest mismatch at case {count}")
        count += 1
    if count != expected_count:
        raise ValueError("Unexpected vector count")
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--libsodium", type=Path, required=True)
    parser.add_argument("--vectors", type=Path,
                        default=Path(__file__).parent / "legacy-hash-interop.vec")
    parser.add_argument('--count', type=int, default=11)
    args = parser.parse_args()
    n = check(args.libsodium, args.vectors, args.count)
    print(f"libsodium: {n} legacy and {n} original-policy cases passed")
