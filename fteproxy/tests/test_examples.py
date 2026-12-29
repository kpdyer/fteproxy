#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Check that standalone examples run without errors and that paired clients
and servers exchange data using FTE.
"""

import os
import queue
import re
import sys
import threading
import subprocess

import pytest


# Get the examples directory
EXAMPLES_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    'examples'
)

LISTENING_PORT_RE = re.compile(r"Listening on port (\d+)")


def run_example(script_path, timeout=30, env=None):
    """Run a Python example script and return (success, stdout, stderr)."""
    result = subprocess.run(
        [sys.executable, script_path],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=os.path.dirname(script_path),
        env=env,
    )
    return result.returncode == 0, result.stdout, result.stderr


def _start_example_server(script_path, label, timeout=15):
    """Start an example server on an ephemeral port and yield (proc, port, stdout_lines)."""
    env = os.environ.copy()
    env["FTE_EXAMPLE_PORT"] = "0"
    proc = subprocess.Popen(
        [sys.executable, script_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=os.path.dirname(script_path),
        env=env,
    )

    stdout_lines = []
    ready_ports = queue.Queue()

    def drain_stdout():
        for line in proc.stdout:
            stdout_lines.append(line)
            match = LISTENING_PORT_RE.search(line)
            if match:
                ready_ports.put(int(match.group(1)))
        ready_ports.put(None)

    reader = threading.Thread(target=drain_stdout, daemon=True)
    reader.start()

    try:
        port = ready_ports.get(timeout=timeout)
    except queue.Empty:
        port = None

    if port is None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        reader.join(timeout=5)
        stderr = proc.stderr.read()
        proc.stdout.close()
        proc.stderr.close()
        pytest.fail(
            f"{label} failed to start:\nstdout: {''.join(stdout_lines)}\nstderr: {stderr}"
        )

    try:
        yield proc, port, stdout_lines
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        reader.join(timeout=5)
        proc.stdout.close()
        proc.stderr.close()


class TestSelfContainedExamples:
    """Test examples that run without a server."""

    def test_simple_encoder(self):
        """Test programmatic/simple_encoder.py"""
        script = os.path.join(EXAMPLES_DIR, 'programmatic', 'simple_encoder.py')
        success, stdout, stderr = run_example(script)
        assert success, f"simple_encoder.py failed:\nstdout: {stdout}\nstderr: {stderr}"
        assert "Roundtrip successful: True" in stdout

    def test_format_demo(self):
        """Test programmatic/format_demo.py"""
        script = os.path.join(EXAMPLES_DIR, 'programmatic', 'format_demo.py')
        success, stdout, stderr = run_example(script)
        assert success, f"format_demo.py failed:\nstdout: {stdout}\nstderr: {stderr}"
        assert "[OK]" in stdout

    def test_custom_format(self):
        """Test programmatic/custom_format.py"""
        script = os.path.join(EXAMPLES_DIR, 'programmatic', 'custom_format.py')
        success, stdout, stderr = run_example(script)
        assert success, f"custom_format.py failed:\nstdout: {stdout}\nstderr: {stderr}"
        assert "[OK]" in stdout or "successfully" in stdout.lower()

    def test_comparison_demo(self):
        """Test formats/comparison_demo.py"""
        script = os.path.join(EXAMPLES_DIR, 'formats', 'comparison_demo.py')
        success, stdout, stderr = run_example(script)
        assert success, f"comparison_demo.py failed:\nstdout: {stdout}\nstderr: {stderr}"
        assert "FORMAT COMPARISON" in stdout

    def test_words_demo(self):
        """Test formats/words_demo.py"""
        script = os.path.join(EXAMPLES_DIR, 'formats', 'words_demo.py')
        success, stdout, stderr = run_example(script)
        assert success, f"words_demo.py failed:\nstdout: {stdout}\nstderr: {stderr}"
        assert "[OK]" in stdout

    def test_http_demo(self):
        """Test formats/http_demo.py"""
        script = os.path.join(EXAMPLES_DIR, 'formats', 'http_demo.py')
        success, stdout, stderr = run_example(script)
        assert success, f"http_demo.py failed:\nstdout: {stdout}\nstderr: {stderr}"
        assert "HTTP" in stdout


class TestClientServerExamples:
    """Test examples that require both client and server."""

    @pytest.fixture
    def chat_server(self):
        """Start the chat server on an ephemeral port."""
        script = os.path.join(EXAMPLES_DIR, 'chat', 'server.py')
        yield from _start_example_server(script, "Chat server")

    @pytest.fixture
    def echo_server(self):
        """Start the echo server on an ephemeral port."""
        script = os.path.join(EXAMPLES_DIR, 'programmatic', 'echo_server.py')
        yield from _start_example_server(script, "Echo server")

    def test_chat_example(self, chat_server):
        """Test the chat client/server example."""
        proc, port, stdout_lines = chat_server
        client_script = os.path.join(EXAMPLES_DIR, 'chat', 'client.py')
        env = os.environ.copy()
        env["FTE_EXAMPLE_PORT"] = str(port)
        
        # Run the client
        result = subprocess.run(
            [sys.executable, client_script],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=os.path.dirname(client_script),
            env=env,
        )
        
        # If failed, also get server output for debugging
        if result.returncode != 0:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            server_stderr = proc.stderr.read()
            pytest.fail(
                f"Chat client failed:\nClient stdout: {result.stdout}\nClient stderr: {result.stderr}\n"
                f"Server stdout: {''.join(stdout_lines)}\nServer stderr: {server_stderr}"
            )
        
        assert "Chat ended" in result.stdout or "[Round 10/10]" in result.stdout

    def test_echo_example(self, echo_server):
        """Test the echo client/server example."""
        _, port, stdout_lines = echo_server
        client_script = os.path.join(EXAMPLES_DIR, 'programmatic', 'echo_client.py')
        env = os.environ.copy()
        env["FTE_EXAMPLE_PORT"] = str(port)
        
        # Run the client
        result = subprocess.run(
            [sys.executable, client_script],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=os.path.dirname(client_script),
            env=env,
        )
        
        assert result.returncode == 0, \
            f"Echo client failed:\nstdout: {result.stdout}\nstderr: {result.stderr}\n" \
            f"Server stdout: {''.join(stdout_lines)}"
        assert "Echo successful" in result.stdout or "received" in result.stdout.lower()


class TestFileTransferExample:
    """Test the file transfer example."""

    def test_reject_bad_transfers(self, tmp_path):
        from examples.programmatic.file_transfer import save_received_file

        destination = tmp_path / "received"
        destination.mkdir()
        checksum = "ba7816bf8f01cfea"  # First 16 hex digits of SHA-256 of b'abc'.
        for name, size, digest in [
            ("short", 4, checksum),
            ("corrupt", 3, "0" * 16),
            ("../outside", 3, checksum),
        ]:
            assert save_received_file(destination, name, size, digest, b"abc") == (False, None)
        assert not list(destination.iterdir())
        assert not (tmp_path / "outside").exists()

        existing = destination / "existing"
        existing.write_bytes(b"original")
        assert save_received_file(destination, "existing", 3, checksum, b"abc") == (False, None)
        assert existing.read_bytes() == b"original"

    def test_file_transfer(self):
        """Test programmatic/file_transfer.py"""
        script = os.path.join(EXAMPLES_DIR, 'programmatic', 'file_transfer.py')
        env = os.environ.copy()
        env["FTE_EXAMPLE_PORT"] = "0"
        success, stdout, stderr = run_example(script, timeout=60, env=env)
        assert success, f"file_transfer.py failed:\nstdout: {stdout}\nstderr: {stderr}"
        assert "success" in stdout.lower() or "[OK]" in stdout
