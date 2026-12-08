import socket
import unittest

from peer_lab import exchange_notes, receive_exact, receive_frame


class FragmentedConnection:
    def __init__(self, chunks):
        self.chunks = iter(chunks)

    def recv(self, size):
        chunk = next(self.chunks, b"")
        if len(chunk) > size:
            raise AssertionError("The exercise requested fewer bytes than the fixture supplies.")
        return chunk


class FramingTests(unittest.TestCase):
    def test_exact_read_joins_short_reads(self):
        self.assertEqual(receive_exact(FragmentedConnection([b"x", b"yz"]), 3), b"xyz")

    def test_eof_before_header_finishes(self):
        with self.assertRaises(EOFError):
            receive_frame(FragmentedConnection([b"\x00"]))

    def test_two_frames_share_one_stream(self):
        left, right = socket.socketpair()
        with left, right:
            right.settimeout(1)
            left.sendall(b'\x00\x07{"n":1}\x00\x07{"n":2}')
            self.assertEqual(receive_frame(right), {"n": 1})
            self.assertEqual(receive_frame(right), {"n": 2})

    def test_rejects_oversized_frame_before_reading_body(self):
        with self.assertRaises(ValueError):
            receive_frame(FragmentedConnection([b"\x02\x01"]))

    def test_two_peers_each_send_and_receive(self):
        self.assertEqual(
            exchange_notes(("Ava", "one"), ("Rin", "café")),
            (("Rin", "café"), ("Ava", "one")),
        )
