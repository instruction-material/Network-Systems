# Send a numbered UDP message

Use local Python 3. Run `python -m unittest -v` to exercise the wire examples
and the loopback exchange, then run `python packet_lab.py` to inspect the
numbered messages.

Sequence 258 occupies bytes `01 02`, while UTF-8 `é` occupies `c3 a9`.
A UTF-8 byte limit cannot be checked with the character count alone. Empty
text produces a two-byte datagram, while a receive timeout means no datagram
arrived in the allowed interval. The receiver reads one extra byte so
oversized input can be rejected before decoding.

The bound address is loopback and the port is chosen by the operating system,
so the example requires no remote service, elevated privileges, or fixed port.
