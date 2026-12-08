import unittest

from packet_lab import decode_message, encode_message, exchange


class PacketTests(unittest.TestCase):
    def test_fixed_wire_encoding(self):
        self.assertEqual(encode_message(258, "é"), b"\x01\x02\xc3\xa9")

    def test_independent_decode_example(self):
        self.assertEqual(decode_message(b"\x00\x09ready"), (9, "ready"))

    def test_byte_length_not_character_count(self):
        with self.assertRaises(ValueError):
            encode_message(0, "é" * 65)

    def test_short_and_oversized_datagrams(self):
        for data in (b"\x00", b"\x00\x01" + b"a" * 129):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                decode_message(data)

    def test_loopback_exchange_includes_empty_text(self):
        self.assertEqual(exchange(["ready", "café", ""]), [(0, "ready"), (1, "café"), (2, "")])
