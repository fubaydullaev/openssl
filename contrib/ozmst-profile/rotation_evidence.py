"""Export public EJBCA software rollover evidence into a native test record."""
import base64
from pathlib import Path
import sys


def certificate(path):
    data = path.read_bytes()
    if path.suffix == ".pem":
        body = data.split(b"-----BEGIN CERTIFICATE-----", 1)[1].split(b"-----END CERTIFICATE-----", 1)[0]
        data = base64.b64decode(b"".join(body.split()), validate=True)
    return data.hex()


def main(linked, unrelated):
    certificates = [certificate(linked / name) for name in
                    ("old.pem", "new.pem", "link.der", "PreviousLeaf.pem", "CurrentLeaf.pem")]
    certificates.extend(certificate(unrelated / name) for name in ("new.pem", "CurrentLeaf.pem"))
    lists = [(linked / name).read_bytes().hex() for name in ("initial.crl", "before.crl", "after.crl")]
    lists.append((unrelated / "before.crl").read_bytes().hex())
    print("|".join(certificates + lists))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Expected linked and unrelated synthetic rotation directories")
    main(Path(sys.argv[1]), Path(sys.argv[2]))
