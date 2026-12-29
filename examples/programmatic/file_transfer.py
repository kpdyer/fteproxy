#!/usr/bin/env python3
"""
FTE File Transfer Example

Demonstrates sending a file through FTE encoding.
The file appears as random words to any network observer.

Run without arguments to execute a self-test.
"""

import socket
import sys
import os
import hashlib
import threading
import tempfile
import fteproxy

# Formats for file transfer
SENDER_FORMAT = "^([a-z]+ )+[a-z]+$"
RECEIVER_FORMAT = "^([A-Z]+ )+[A-Z]+$"

PORT = int(os.environ.get("FTE_EXAMPLE_PORT", "50008"))
CHUNK_SIZE = 4096


def send_file(filename: str, host: str = "127.0.0.1", port: int = PORT):
    """Send a file through FTE encoding."""
    if not os.path.exists(filename):
        print(f"Error: File '{filename}' not found")
        return False
    
    # Read file
    with open(filename, "rb") as f:
        data = f.read()
    
    file_hash = hashlib.sha256(data).hexdigest()[:16]
    
    print(f"Sending file: {filename}")
    print(f"Size: {len(data)} bytes")
    print(f"Hash: {file_hash}")
    
    # Create FTE socket
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock = None
    try:
        sock = fteproxy.wrap_socket(
            raw_sock,
            outgoing_regex=SENDER_FORMAT,
            outgoing_length=256,
            incoming_regex=RECEIVER_FORMAT,
            incoming_length=256,
            negotiate=False
        )
        
        sock.connect((host, port))
        
        # Send file info first (filename and size)
        basename = os.path.basename(filename)
        info = f"{basename}:{len(data)}:{file_hash}".encode()
        sock.sendall(info + b"\n")
        
        # Send file data
        sock.sendall(data)
    finally:
        if sock is not None:
            sock.close()
        else:
            raw_sock.close()
    
    print("File sent successfully!")
    return True


def receive_file(save_dir: str = ".", port: int = PORT, on_ready=None):
    """Receive a file through FTE encoding. Returns (success, saved_path)."""
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock = None
    conn = None
    try:
        sock = fteproxy.wrap_socket(
            raw_sock,
            outgoing_regex=RECEIVER_FORMAT,
            outgoing_length=256,
            incoming_regex=SENDER_FORMAT,
            incoming_length=256,
            negotiate=False
        )
        
        sock.bind(("", port))
        sock.listen(1)
        bound_port = raw_sock.getsockname()[1]
        print(f"Waiting for file on port {bound_port}...", flush=True)
        if on_ready is not None:
            on_ready(bound_port)
        
        conn, addr = sock.accept()
        print(f"Connected from {addr}")
        
        # Receive file info
        info_data = b""
        while b"\n" not in info_data:
            chunk = conn.recv(1024)
            if not chunk:
                break
            info_data += chunk
        
        info_line, remainder = info_data.split(b"\n", 1)
        filename, size_str, expected_hash = info_line.decode().split(":")
        size = int(size_str)
        
        print(f"Receiving: {filename}")
        print(f"Size: {size} bytes")
        
        # Receive file data
        data = remainder
        while len(data) < size:
            chunk = conn.recv(CHUNK_SIZE)
            if not chunk:
                break
            data += chunk
    finally:
        if conn is not None:
            conn.close()
        if sock is not None:
            sock.close()
        else:
            raw_sock.close()
    
    return save_received_file(save_dir, filename, size, expected_hash, data)


def save_received_file(save_dir, filename, size, expected_hash, data):
    """Save a complete transfer under a new filename in the receiver directory."""
    if not filename or filename in (".", "..") or os.path.basename(filename) != filename:
        print("Invalid filename")
        return False, None

    if len(data) != size or hashlib.sha256(data).hexdigest()[:16] != expected_hash:
        print("File size or hash mismatch")
        return False, None

    save_path = os.path.join(save_dir, filename)
    try:
        with open(save_path, "xb") as f:
            f.write(data)
    except FileExistsError:
        print(f"File already exists: {save_path}")
        return False, None

    print(f"File saved: {save_path}")
    return True, save_path


def run_self_test(port: int = PORT):
    """Run a self-test that sends and receives a file."""
    print("=" * 50)
    print("FTE File Transfer Self-Test")
    print("=" * 50)
    print()
    
    # Create a temp file with test data
    test_content = b"This is a test file for FTE file transfer.\n" * 100
    
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create test file
        test_file = os.path.join(tmpdir, "test_input.txt")
        with open(test_file, "wb") as f:
            f.write(test_content)
        
        original_hash = hashlib.sha256(test_content).hexdigest()
        print(f"Created test file: {len(test_content)} bytes")
        print(f"Original hash: {original_hash[:16]}")
        print()
        
        receive_dir = os.path.join(tmpdir, "received")
        os.mkdir(receive_dir)

        # Start receiver in a thread and wait until it is listening.
        received_result = [None, None]  # [success, path]
        ready = threading.Event()
        bound_port = [None]

        def on_ready(actual_port):
            bound_port[0] = actual_port
            ready.set()
        
        def receiver_thread():
            try:
                received_result[0], received_result[1] = receive_file(
                    receive_dir, port=port, on_ready=on_ready
                )
            except Exception as e:
                print(f"Receiver error: {e}")
                received_result[0] = False
                ready.set()
        
        receiver = threading.Thread(target=receiver_thread, daemon=True)
        receiver.start()
        
        if not ready.wait(timeout=10):
            print("[FAIL] Receiver failed to start")
            return 1
        if bound_port[0] is None:
            receiver.join(timeout=5)
            print("[FAIL] Receiver failed to bind")
            return 1
        
        # Send the file
        print()
        send_success = send_file(test_file, port=bound_port[0])
        
        # Wait for receiver to finish
        receiver.join(timeout=30)
        if receiver.is_alive():
            print("[FAIL] Receiver timed out")
            return 1
        
        print()
        print("=" * 50)
        
        # Verify results
        if not send_success:
            print("[FAIL] Send failed")
            return 1
        
        if not received_result[0]:
            print("[FAIL] Receive failed or hash mismatch")
            return 1
        
        # Verify received content
        with open(received_result[1], "rb") as f:
            received_content = f.read()
        
        if received_content == test_content:
            print("[OK] File transfer successful - content verified")
            return 0
        else:
            print("[FAIL] Received content does not match original")
            return 1


def main():
    if len(sys.argv) < 2:
        # Run self-test when no arguments
        return run_self_test()
    
    command = sys.argv[1].lower()
    
    if command == "test":
        return run_self_test()
    elif command == "receive":
        success, _ = receive_file()
        return 0 if success else 1
    elif command == "send":
        if len(sys.argv) < 3:
            print("Error: Please specify a file to send")
            return 1
        host = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"
        success = send_file(sys.argv[2], host)
        return 0 if success else 1
    elif command == "help" or command == "--help":
        print("FTE File Transfer")
        print("================")
        print()
        print("Usage:")
        print(f"  {sys.argv[0]}                   - Run self-test")
        print(f"  {sys.argv[0]} test              - Run self-test")
        print(f"  {sys.argv[0]} receive           - Wait for incoming file")
        print(f"  {sys.argv[0]} send <file> [host] - Send a file")
        print()
        print("Example:")
        print(f"  Terminal 1: {sys.argv[0]} receive")
        print(f"  Terminal 2: {sys.argv[0]} send myfile.txt")
        return 0
    else:
        print(f"Unknown command: {command}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
