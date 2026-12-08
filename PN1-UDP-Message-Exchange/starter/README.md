# Send a numbered UDP message

Run with local Python 3. The site IDE can edit and export the source files.
Use a local terminal for the socket exchange.

Each datagram starts with a two-byte unsigned sequence number in big-endian
order. The rest is UTF-8 text, with at most 128 bytes. Empty text is valid and
still carries the two-byte header. Reject an out-of-range sequence or a
datagram outside the allowed size with `ValueError`.

1. Predict the bytes for sequence 258 and the text `é`.
2. Implement the encoder and decoder. Run `python -m unittest -v` and compare
   the answer with the fixed wire examples.
3. Run `python packet_lab.py`. The example binds to loopback with an operating
   system-selected port and sends three datagrams. Match each printed sequence
   to one send and explain how the empty text differs from having no reply.
4. Compare this local observation with UDP's rules on a real network, where
   loss, duplication, and reordering remain possible.
