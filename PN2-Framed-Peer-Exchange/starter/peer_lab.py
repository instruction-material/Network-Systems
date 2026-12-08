"""Use length-prefixed TCP messages to exchange notes between two local peers."""

import json
import socket
from concurrent.futures import ThreadPoolExecutor

ADDRESS = "127.0.0.1"
TIMEOUT_SECONDS = 2
HEADER_BYTES = 2
MAX_PAYLOAD = 512
NOTE_REQUEST = {"type": "get-note"}


def receive_exact(connection, size):
    # Read repeatedly until all bytes arrive; a short read is not EOF.
    raise NotImplementedError("Implement receive_exact.")


def send_frame(connection, message):
    payload = json.dumps(message, ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("Frame exceeds the payload limit.")
    connection.sendall(len(payload).to_bytes(HEADER_BYTES, "big") + payload)


def receive_frame(connection):
    # Read the header, validate the length, and decode one JSON object.
    raise NotImplementedError("Implement receive_frame.")



class Peer:
    def __init__(self, name, note, listener):
        self.name = name
        self.note = note
        self.listener = listener

    def serve_one(self):
        connection, _ = self.listener.accept()
        with connection:
            connection.settimeout(TIMEOUT_SECONDS)
            if receive_frame(connection) != NOTE_REQUEST:
                raise ValueError("Expected a note request.")
            send_frame(connection, {"type": "note", "name": self.name, "text": self.note})

    def request_note(self, destination_port):
        with socket.create_connection((ADDRESS, destination_port), timeout=TIMEOUT_SECONDS) as connection:
            send_frame(connection, NOTE_REQUEST)
            response = receive_frame(connection)
            if response.get("type") != "note":
                raise ValueError("Expected a note response.")
            if not isinstance(response.get("name"), str) or not isinstance(response.get("text"), str):
                raise ValueError("A note requires a text name and body.")
            return response["name"], response["text"]


def open_listener():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind((ADDRESS, 0))
        listener.listen(1)
        listener.settimeout(TIMEOUT_SECONDS)
        return listener
    except OSError:
        listener.close()
        raise


def exchange_notes(first, second):
    with open_listener() as first_socket, open_listener() as second_socket:
        a = Peer(*first, first_socket)
        b = Peer(*second, second_socket)
        with ThreadPoolExecutor(max_workers=2) as workers:
            a_server = workers.submit(a.serve_one)
            b_server = workers.submit(b.serve_one)
            a_received = a.request_note(second_socket.getsockname()[1])
            b_received = b.request_note(first_socket.getsockname()[1])
            a_server.result()
            b_server.result()
            return a_received, b_received


if __name__ == "__main__":
    for name, note in exchange_notes(("Ava", "Meet at the library"), ("Rin", "Bring café notes")):
        print(f"Received from {name}: {note}")
