#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Test _FTESocketWrapper.recv() read limits and EOF handling, including
a peer closing the TCP connection with an incomplete covertext cell
still buffered in the decoder.
"""

import socket

import pytest

import fteproxy
import fteproxy.conf
import fteproxy.defs
import fteproxy.network_io
import fteproxy.record_layer


FORMAT = 'manual-http-request'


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
    """Return queued ``chunks`` from recv(), then b'' on every call, as a TCP
    socket does after the peer closes the connection.

    ``spin_cap`` fails the test quickly if the reader loops forever.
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
        """Return b'' (EOF) if the peer closes mid-cell.

        The truncated covertext can never form a complete cell. Reading
        again would leave recv() spinning on a closed socket.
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


class TestPreNegotiationAndClientSetup:
    """Tests for bytearray pre-negotiation buffering, min-frame guard, and
    single _init_encoders setup."""

    def test_min_request_length_guard_skips_scan_until_threshold(self, monkeypatch):
        calls = []
        fake = FakeSocket([])
        wrapper = fteproxy.wrap_socket(fake)
        orig = wrapper._negotiation_manager.doServerSideNegotiation

        def spy(data):
            calls.append(len(data))
            return orig(data)

        monkeypatch.setattr(wrapper._negotiation_manager, 'doServerSideNegotiation', spy)
        min_len = fteproxy._min_request_length()
        assert min_len == 176

        for _ in range(min_len - 1):
            with pytest.raises(fteproxy.ChannelNotReadyException):
                wrapper._processRecv(b'x')
        assert calls == []
        assert isinstance(wrapper._preNegotiationBuffer_incoming, bytearray)
        assert len(wrapper._preNegotiationBuffer_incoming) == min_len - 1

        with pytest.raises(fteproxy.ChannelNotReadyException):
            wrapper._processRecv(b'x')
        assert calls == [min_len]

        # Direct _acceptNegotiation also short-circuits on undersized inputs.
        with pytest.raises(fteproxy.NegotiationFailedException):
            wrapper._negotiation_manager._acceptNegotiation(b'x')

    def test_min_request_length_tracks_defs_release_switch(self, monkeypatch):
        monkeypatch.setitem(fteproxy.conf.conf, 'fteproxy.defs.release', '20131224')
        monkeypatch.setattr(fteproxy.defs, '_definitions', None)
        assert fteproxy._min_request_length() == 256

        monkeypatch.setitem(fteproxy.conf.conf, 'fteproxy.defs.release', '20260110')
        monkeypatch.setattr(fteproxy.defs, '_definitions', None)
        assert fteproxy._min_request_length() == 176

    def test_fragmented_4k_chunks_buffer_without_low_cap(self):
        wrapper = fteproxy.wrap_socket(FakeSocket([]))
        chunk = b'z' * 4096
        for _ in range(16):
            with pytest.raises(fteproxy.ChannelNotReadyException):
                wrapper._processRecv(chunk)
        assert isinstance(wrapper._preNegotiationBuffer_incoming, bytearray)
        assert len(wrapper._preNegotiationBuffer_incoming) == 16 * 4096

    @pytest.mark.parametrize("lang", ["manual-http-request", "binary-request"])
    def test_fragmented_valid_negotiation_completes_and_resets(self, monkeypatch, lang):
        monkeypatch.setitem(fteproxy.conf.conf, 'runtime.state.upstream_language', lang)
        monkeypatch.setitem(fteproxy.conf.conf, 'runtime.fteproxy.record_layer.mode', 'hybrid')
        regex = fteproxy.defs.getRegex(lang)
        length = fteproxy.defs.getLength(lang)
        client = fteproxy.wrap_socket(FakeSocket([]), regex, length, regex, length)
        neg = client._processSend()
        assert client._encoder._seq == 0

        server = fteproxy.wrap_socket(FakeSocket([]))
        step = 137
        for offset in range(0, len(neg), step):
            piece = neg[offset:offset + step]
            if offset + step < len(neg):
                with pytest.raises(fteproxy.ChannelNotReadyException):
                    server._processRecv(piece)
            else:
                assert server._processRecv(piece) == b''
        assert server._negotiationComplete is True
        assert isinstance(server._preNegotiationBuffer_incoming, bytearray)
        assert len(server._preNegotiationBuffer_incoming) == 0

        # Confirm seq stayed at 0 on the client encoder after negotiation.
        client._encoder.push(b'ping')
        server._decoder.push(client._encoder.pop())
        assert server._decoder.pop() == b'ping'

    def test_process_send_initializes_encoders_once(self, monkeypatch):
        regex, length = _regex_length()
        client = fteproxy.wrap_socket(FakeSocket([]), regex, length, regex, length)
        init_calls = 0
        orig_init = client._negotiation_manager._init_encoders
        make_cell_encoders = []
        orig_make_cell = client._negotiation_manager._makeNegotiationCell

        def spy_init(*args, **kwargs):
            nonlocal init_calls
            init_calls += 1
            return orig_init(*args, **kwargs)

        def spy_make_cell(encoder):
            make_cell_encoders.append(encoder)
            return orig_make_cell(encoder)

        monkeypatch.setattr(client._negotiation_manager, '_init_encoders', spy_init)
        monkeypatch.setattr(client._negotiation_manager, '_makeNegotiationCell', spy_make_cell)

        neg = client._processSend()
        assert neg
        assert init_calls == 1
        assert make_cell_encoders == [client._encoder]
        assert client._encoder._seq == 0

    def test_negotiation_miss_logs_only_at_debug(self, monkeypatch, capsys):
        monkeypatch.setitem(fteproxy.conf.conf, 'runtime.loglevel', 3)
        nm = fteproxy.NegotiationManager(None, None)
        with pytest.raises(fteproxy.NegotiationFailedException):
            nm._acceptNegotiation(b'x' * 300)
        assert capsys.readouterr().out == ''

        monkeypatch.setitem(fteproxy.conf.conf, 'runtime.loglevel', 4)
        with pytest.raises(fteproxy.NegotiationFailedException):
            nm._acceptNegotiation(b'x' * 300)
        assert 'DEBUG:' in capsys.readouterr().out
