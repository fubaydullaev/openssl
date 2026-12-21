"""Prepare experimental 128-bit Ozmst 285 algorithm 1 trailers."""
import argparse
from pathlib import Path

BLOCK_BYTES = 16
MODULUS = 1 << 128


def research_trailers(message, *, checksum_byte_order):
    """Return length || checksum under an explicitly selected research rule."""
    if checksum_byte_order not in ("big", "little"):
        raise ValueError("Specify checksum_byte_order as big or little")
    length = (8 * len(message)) % MODULUS
    checksum = 0
    for offset in range(0, len(message), BLOCK_BYTES):
        block = message[offset:offset + BLOCK_BYTES].ljust(BLOCK_BYTES, b"\0")
        checksum = (checksum + int.from_bytes(block, checksum_byte_order)) % MODULUS
    return length.to_bytes(BLOCK_BYTES, "big") + checksum.to_bytes(
        BLOCK_BYTES, checksum_byte_order)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("message", type=Path)
    parser.add_argument("--checksum-byte-order", choices=("big", "little"),
                        required=True)
    args = parser.parse_args()
    print(research_trailers(args.message.read_bytes(),
                            checksum_byte_order=args.checksum_byte_order).hex())


if __name__ == "__main__":
    main()
