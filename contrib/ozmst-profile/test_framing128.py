"""Independent serialization checks for the research framing rule."""
import unittest
from framing128 import research_trailers


class FramingTests(unittest.TestCase):
    def test_empty(self):
        for order in ("big", "little"):
            self.assertEqual(research_trailers(b"", checksum_byte_order=order), bytes(32))

    def test_short_and_exact_block(self):
        for n in (1, 15, 16):
            message = bytes(range(1, n + 1))
            expected = (8 * n).to_bytes(16, "big") + message.ljust(16, b"\0")
            for order in ("big", "little"):
                self.assertEqual(research_trailers(message, checksum_byte_order=order), expected)

    def test_partial_second_block_and_wrap(self):
        message = bytes([255]) * 16 + b"\x01"
        length = bytes(15) + b"\x88"
        self.assertEqual(research_trailers(message, checksum_byte_order="big"),
                         length + b"\0" + bytes([255]) * 15)
        self.assertEqual(research_trailers(message, checksum_byte_order="little"),
                         length + bytes(16))

    def test_carry_direction(self):
        message = bytes(15) + b"\xff" + bytes(15) + b"\x01"
        length = bytes(14) + b"\x01\x00"
        self.assertEqual(research_trailers(message, checksum_byte_order="big"),
                         length + bytes(14) + b"\x01\x00")
        self.assertEqual(research_trailers(message, checksum_byte_order="little"),
                         length + bytes(16))

    def test_no_inferred_order(self):
        with self.assertRaises(TypeError):
            research_trailers(b"abc")
        with self.assertRaises(ValueError):
            research_trailers(b"abc", checksum_byte_order="native")


if __name__ == "__main__":
    unittest.main()
