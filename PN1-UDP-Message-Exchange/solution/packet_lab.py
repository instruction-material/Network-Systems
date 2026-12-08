"""Send and receive numbered UDP messages on an IPv4 loopback address."""

import socket

MAX_TEXT_BYTES = 128
HEADER_BYTES = 2
MAX_DATAGRAM_BYTES = HEADER_BYTES + MAX_TEXT_BYTES


def encode_message(sequence, message):
    if not 0 <= sequence <= 65535:
        raise ValueError("Sequence must be an unsigned 16-bit number.")
    payload = message.encode("utf-8")
    if len(payload) > MAX_TEXT_BYTES:
        raise ValueError("Message exceeds the byte limit.")
    return sequence.to_bytes(HEADER_BYTES, "big") + payload


def decode_message(datagram):
    if not HEADER_BYTES <= len(datagram) <= MAX_DATAGRAM_BYTES:
        raise ValueError("Datagram length is outside the protocol limits.")
    return (
        int.from_bytes(datagram[:HEADER_BYTES], "big"),
        datagram[HEADER_BYTES:].decode("utf-8"),
    )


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
