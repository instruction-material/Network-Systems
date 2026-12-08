# Exchange notes between peers

Edit or export the files in the site IDE, then run the exercises with local Python 3.
Run `python -m unittest -v` from this folder. The starter has incomplete framing routines.

TCP carries an ordered byte stream. A note frame starts with a two-byte
big-endian length, followed by that many UTF-8 bytes containing a JSON object.
The length must be 1 through 512. An empty read means the connection closed.
A short nonempty read can still be part of a complete frame.

Implement `receive_exact` and `receive_frame`. Probe fragmented and merged
frames using the supplied tests. Then run `python peer_lab.py` to exchange
two short notes over loopback. Both peers listen and both initiate a request.
The demo already knows the two local endpoints, so discovery is a separate task.
