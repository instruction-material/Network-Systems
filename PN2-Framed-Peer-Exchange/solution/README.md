# Exchange notes between peers

Run `python -m unittest -v` and `python peer_lab.py` with local Python 3.
The first command tests short reads, early EOF, combined frames, a length
cap, and an actual bidirectional note exchange.

Each peer opens its own listener and makes one outgoing request to the other
peer. The request and response share that outgoing TCP connection. A peer can
simultaneously serve someone else on a different connection. Automatic port
selection means there is no fixed service address or remote dependency.
