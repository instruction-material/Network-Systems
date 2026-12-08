"""Send and receive numbered UDP messages on an IPv4 loopback address."""

import socket

MAX_TEXT_BYTES = 128
HEADER_BYTES = 2
MAX_DATAGRAM_BYTES = HEADER_BYTES + MAX_TEXT_BYTES


def encode_message(sequence, message):
    # Encode the sequence as two big-endian bytes followed by UTF-8 text.
    raise NotImplementedError("Implement encode_message.")


def decode_message(datagram):
    # Validate the length and recover the sequence number and text.
    raise NotImplementedError("Implement decode_message.")


def exchange(messages):
    """Return each locally received (sequence, message) pair."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            received = []
            for sequence, message in enumerate(messages):
                sender.sendto(encode_message(sequence, message), receiver.getsockname())
                datagram, _ = receiver.recvfrom(MAX_DATAGRAM_BYTES + 1)
                received.append(decode_message(datagram))
            return received


if __name__ == "__main__":
    for sequence, message in exchange(["ready", "café", ""]):
        print(f"sequence={sequence}, message={message!r}")
