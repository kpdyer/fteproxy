#!/usr/bin/env python3
"""
FTE-Powered Echo Server

Listens for FTE-encoded connections and echoes back any received data.
The transmitted data looks like space-separated words to any observer.
"""

import os
import sys
import socket
import fteproxy

# Define the regex formats for each direction
# Client->Server: looks like lowercase words
CLIENT_TO_SERVER = "^([a-z]+ )+[a-z]+$"
# Server->Client: looks like UPPERCASE words  
SERVER_TO_CLIENT = "^([A-Z]+ )+[A-Z]+$"

HOST = ""          # All interfaces
PORT = int(os.environ.get("FTE_EXAMPLE_PORT", "50007"))       # Arbitrary port


def main():
    print("FTE Echo Server")
    print("===============")
    print("Client->Server format: words (lowercase)")
    print("Server->Client format: WORDS (UPPERCASE)")
    print()

    raw_sock = None
    sock = None
    conn = None
    try:
        # Create a regular TCP socket
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        # Wrap it with FTE encoding
        sock = fteproxy.wrap_socket(
            raw_sock,
            outgoing_regex=SERVER_TO_CLIENT,
            outgoing_length=256,
            incoming_regex=CLIENT_TO_SERVER,
            incoming_length=256,
            negotiate=False  # Both sides know the formats
        )
        
        sock.bind((HOST, PORT))
        sock.listen(1)
        bound_port = raw_sock.getsockname()[1]

        print(f"Listening on port {bound_port}", flush=True)
        print("Waiting for connection...", flush=True)
        conn, addr = sock.accept()
        print(f"Connected by {addr}")
        
        messages_echoed = 0
        while True:
            data = conn.recv(1024)
            if not data:
                break
            print(f"Received: {data.decode()}")
            conn.sendall(data)  # Echo back
            print(f"Echoed back: {data.decode()}")
            messages_echoed += 1
        
        print("Connection closed")
        
        if messages_echoed > 0:
            print(f"[OK] Echoed {messages_echoed} message(s) successfully")
            return 0
        else:
            print("[FAIL] No messages were echoed")
            return 1
            
    except Exception as e:
        print(f"[ERROR] {e}")
        return 1
    finally:
        if conn is not None:
            conn.close()
        if sock is not None:
            sock.close()
        elif raw_sock is not None:
            raw_sock.close()


if __name__ == "__main__":
    sys.exit(main())
