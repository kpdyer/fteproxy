#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests for _FTESocketWrapper.recv() read limits and connection-close semantics.

These exercise a gap in the existing suite: what recv() does when the peer
closes the TCP connection while undecodable bytes remain buffered in the
decoder (e.g. the peer was cut off part-way through a covertext cell).
"""

import socket

import pytest

import fteproxy
import fteproxy.conf
import fteproxy.defs
import fteproxy.network_io
import fteproxy.record_layer


FORMAT = 'manual-http-request'


@pytest.fixture(autouse=True)
def _defs():
    fteproxy.conf.setValue('runtime.mode', 'client')
    fteproxy.defs.load_definitions()


def _regex_length():
    return (fteproxy.defs.getRegex(FORMAT), fteproxy.defs.getLength(FORMAT))


def _make_cell(payload):
    """Encode ``payload`` into one covertext record-layer cell."""
    pattern, length = _regex_length()
    key = fteproxy.conf.getValue('runtime.fteproxy.encrypter.key')
    header = fteproxy._make_cipher(pattern, length, key)
    # Build through _record_encoder so the cell matches the configured mode (the
    # wrapper under test decodes with whatever mode conf says).
    encoder = fteproxy._record_encoder(header, key)
    encoder.push(payload)
    return encoder.pop()


class FakeSocket:
    """A minimal socket stand-in.

    Yields the queued ``chunks`` from recv() and then returns b'' forever,
    which is exactly how a real TCP socket behaves once the peer has closed
    the connection (recv() returns b'' on every subsequent call). ``spin_cap``
    turns an accidental infinite read loop into a fast, deterministic failure
    instead of hanging the test process.
    """

    def __init__(self, chunks, spin_cap=5000):
        self._chunks = list(chunks)
        self._spin_cap = spin_cap
        self.eof_reads = 0
        self.sent = []

    def recv(self, _bufsize):
        if self._chunks:
            return self._chunks.pop(0)
        self.eof_reads += 1
        if self.eof_reads > self._spin_cap:
            raise AssertionError(
                "recv() spun on a closed socket %d times without returning "
                "EOF" % self.eof_reads)
        return b''

    def sendall(self, data):
        self.sent.append(data)


def _wrap(fake):
    regex, length = _regex_length()
    return fteproxy.wrap_socket(
        fake,
        outgoing_regex=regex, outgoing_length=length,
        incoming_regex=regex, incoming_length=length,
        negotiate=False)


def test_client_read_first_sends_negotiation_once():
    fake = FakeSocket([_make_cell(b'hello')])
    regex, length = _regex_length()
    client = fteproxy.wrap_socket(fake, regex, length, regex, length)
    assert client.recv(0) == b''
    assert not fake.sent
    assert client.recv(2) == b'he'
    assert client.recv(3) == b'llo'
    assert len(fake.sent) == 1


@pytest.mark.parametrize("mode", ["hybrid", "format"])
def test_small_reads_drain_plaintext_before_polling(monkeypatch, mode):
    monkeypatch.setitem(fteproxy.conf.conf, 'runtime.fteproxy.record_layer.mode', mode)
    sender, receiver = socket.socketpair()
    with sender, receiver:
        receiver.settimeout(1)
        wrapped = _wrap(receiver)
        sender.sendall(_make_cell(b'hello'))

        assert wrapped.recv(2) == b'he'
        assert wrapped.pending() == 3
        assert wrapped.recv(0) == b''
        with pytest.raises(ValueError):
            wrapped.recv(-1)
        # No more wire bytes are readable, but the relay must still see data.
        read = fteproxy.network_io.recvall_from_socket
        assert read(wrapped, 2, select_timeout=0) == [True, b'll']
        assert read(wrapped, 2, select_timeout=0) == [True, b'o']
        assert wrapped.pending() == 0
        assert read(wrapped, 2, select_timeout=0) == [True, b'']
        sender.close()
        assert read(wrapped, 2, select_timeout=1) == [False, b'']


class TestServerNegotiationEOF:
    """A server-role wrapper whose peer closes before negotiating reports EOF.

    Regression test for a relay worker leak: a failed negotiation used to raise
    ``socket.timeout`` ("not ready yet") even after the peer had closed, so the
    worker re-polled a closed socket at the throttle rate forever. Under libfte
    0.4 every mismatched peer (a 0.3 client, a wrong key, a wrong
    --record-layer-mode, a port scanner) takes this path.
    """

    def _server_wrap(self, fake):
        return fteproxy.wrap_socket(fake)  # no formats given: server role

    def test_close_without_data_returns_eof(self):
        fake = FakeSocket([])
        assert self._server_wrap(fake).recv(65536) == b''
        assert fake.eof_reads == 1

    def test_garbage_then_close_returns_eof(self):
        fake = FakeSocket([b'not a negotiation cell'])
        wrapper = self._server_wrap(fake)
        with pytest.raises(socket.timeout):  # cell incomplete: keep waiting
            wrapper.recv(65536)
        assert wrapper.recv(65536) == b''    # peer gone: EOF, not another wait
        assert fake.eof_reads == 1


class TestRecvEOF:
    """recv() must report EOF (return b'') once the peer has closed."""

    def test_clean_eof_returns_empty(self):
        """Peer closes with nothing buffered -> recv() returns b''."""
        wrapper = _wrap(FakeSocket([]))
        assert wrapper.recv(65536) == b''

    def test_complete_cell_then_eof(self):
        """A full cell is delivered, then recv() reports EOF on the next call."""
        wrapper = _wrap(FakeSocket([_make_cell(b'hello')]))
        assert wrapper.recv(65536) == b'hello'
        assert wrapper.recv(65536) == b''

    def test_truncated_cell_after_close_returns_eof(self):
        """Peer closes mid-cell (truncated covertext left in the buffer).

        The leftover bytes can never form a complete cell because the peer is
        gone, so recv() must return b'' (EOF) rather than busy-looping on a
        closed socket forever.
        """
        truncated = _make_cell(b'hello')[:-3]
        fake = FakeSocket([truncated])
        wrapper = _wrap(fake)
        assert wrapper.recv(65536) == b''

    def test_good_cell_then_truncated_tail_then_eof(self):
        """Decode the good cell, then report EOF for the truncated tail."""
        good = _make_cell(b'hello')
        truncated_tail = _make_cell(b'world')[:-3]
        fake = FakeSocket([good + truncated_tail])
        wrapper = _wrap(fake)
        assert wrapper.recv(65536) == b'hello'
        assert wrapper.recv(65536) == b''
