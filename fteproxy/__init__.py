#!/usr/bin/env python3
# -*- coding: utf-8 -*-

__version__ = "0.4.0"

import os
import operator
import sys
import hmac
import functools
import socket
import hashlib

import fteproxy.conf
import fteproxy.defs
import fteproxy.record_layer

import fte

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


@functools.lru_cache(maxsize=256)
def _make_cipher(pattern, length, key):
    """Build a libfte 0.4 cipher that hides bytes as one fixed-length covertext.

    Each covertext matches ``pattern`` and is exactly ``length`` bytes long.
    This replaces libfte 0.3's ``fte.Encoder(regex, fixed_slice, key)``.
    Each call to ``encrypt`` or ``decrypt`` handles one whole covertext.
    The record layer splits and frames the stream.

    libfte 0.3 cached DFAs globally. In 0.4 each ``RegexFormat`` compiles
    its own DFA (0.5 to 1.5 ms per format). Building a cipher per socket
    and negotiation attempt raised setup time from about 3 ms to about
    9 ms. We cache the cipher across connections and threads because
    ``fte.FTE`` uses read-only tables and draws a fresh nonce on each call.
    """
    return fte.FTE(
        output_format=fte.RegexFormat(pattern, length=length),
        key=key,
    )


def _hybrid_mode():
    """Return whether the record layer uses 'hybrid' mode.

    In 'hybrid' mode (the default), only a fixed-length header matches
    the format. The raw authenticated body looks like random data and
    allows much faster bulk transfers. In 'format' mode, every byte
    matches the target format. See ``runtime.fteproxy.record_layer.mode``
    in ``fteproxy.conf``.
    """
    return fteproxy.conf.getValue('runtime.fteproxy.record_layer.mode') == 'hybrid'


class _AEADBody:
    """AES-128-CTR + HMAC-SHA256 (Encrypt-then-MAC) carrier for hybrid-mode bodies.

    Matches libfte's AE construction (the FTE paper's CTR+HMAC). Under
    fteproxy's static shared key, Encrypt-then-MAC means a nonce collision costs
    only the confidentiality of the colliding pair, never authenticity. Each
    record binds its sequence number into the MAC, so a record reordered,
    dropped, or replayed within its stream fails authentication. The key is
    shared by every connection and both directions, so a record replayed at the
    same position of another stream is not detected (see SECURITY.md). The
    encryption and MAC subkeys are derived from a distinct namespace,
    domain-separated from the header cipher's key. libfte does the
    same construction for the formatted header; this is the raw-body counterpart
    the FTE paper appended as unformatted ciphertext.
    """
    _NONCE = 12
    _TAG = 16
    _COUNTER = 16  # AES block: 12-byte nonce || 4-byte block counter
    # Largest body a single record carries. Bounds memory and amortizes the one
    # formatted header per record over a large payload.
    max_plaintext_bytes = 2 ** 20
    # Largest framed body (nonce || ciphertext || tag) a header may announce;
    # the decoder refuses to buffer more than this for one record.
    max_framed_bytes = max_plaintext_bytes + _NONCE + _TAG

    def __init__(self, key):
        enc_key = hashlib.sha256(key + b'fteproxy/record-layer/body/enc/v3').digest()[:16]
        mac_key = hashlib.sha256(key + b'fteproxy/record-layer/body/mac/v3').digest()
        self._aes = algorithms.AES(enc_key)
        self._mac = hmac.new(mac_key, digestmod=hashlib.sha256)

    def _counter(self, nonce):
        return nonce + b'\x00' * (self._COUNTER - self._NONCE)

    def _tag(self, seq, *parts):
        mac = self._mac.copy()
        mac.update(seq.to_bytes(8, 'big'))
        for part in parts:
            mac.update(part)
        return mac.digest()[:self._TAG]

    def encrypt(self, plaintext, seq):
        nonce = os.urandom(self._NONCE)
        enc = Cipher(self._aes, modes.CTR(self._counter(nonce))).encryptor()
        ciphertext = enc.update(plaintext) + enc.finalize()
        return b''.join((nonce, ciphertext, self._tag(seq, nonce, ciphertext)))

    def decrypt(self, framed, seq):
        if isinstance(framed, bytes):
            view = memoryview(framed)
        elif isinstance(framed, memoryview):
            # Copy writable, non-contiguous, or non-byte views so MAC checks
            # cannot hit BufferError, slice wrong widths, or race mutations.
            if (
                not framed.readonly
                or not framed.c_contiguous
                or framed.itemsize != 1
                or framed.format != 'B'
            ):
                view = memoryview(framed.tobytes())
            else:
                view = framed
        else:
            view = memoryview(bytes(framed))
        tag = view[-self._TAG:]
        if not hmac.compare_digest(self._tag(seq, view[:-self._TAG]), tag):
            raise InvalidTag()
        nonce = bytes(view[:self._NONCE])
        dec = Cipher(self._aes, modes.CTR(self._counter(nonce))).decryptor()
        return dec.update(view[self._NONCE:-self._TAG]) + dec.finalize()


def _make_body_cipher(key):
    """The AEAD carrier for hybrid-mode record bodies (see :class:`_AEADBody`)."""
    return _AEADBody(key)


def _record_encoder(header_cipher, key):
    body = _make_body_cipher(key) if _hybrid_mode() else None
    return fteproxy.record_layer.Encoder(cipher=header_cipher, body_cipher=body)


def _record_decoder(header_cipher, key):
    body = _make_body_cipher(key) if _hybrid_mode() else None
    return fteproxy.record_layer.Decoder(cipher=header_cipher, body_cipher=body)


class InvalidRoleException(Exception):
    pass


class NegotiationFailedException(Exception):
    pass


class ChannelNotReadyException(Exception):
    pass


class NegotiateTimeoutException(Exception):

    """Raised when negotiation fails to complete after """ + str(fteproxy.conf.getValue('runtime.fteproxy.negotiate.timeout')) + """ seconds.
    """
    pass


def fatal_error(msg):
    if fteproxy.conf.getValue('runtime.loglevel') in [1,2,3]:
        print('ERROR:', msg)
    sys.exit(1)


def warn(msg):
    if fteproxy.conf.getValue('runtime.loglevel') in [2,3]:
        print('WARN:', msg)


def info(msg):
    if fteproxy.conf.getValue('runtime.loglevel') in [3, 4]:
        print('INFO:', msg)


def debug(msg):
    if fteproxy.conf.getValue('runtime.loglevel') >= 4:
        print('DEBUG:', msg)


_min_request_length_cache = None


def _min_request_length(languages=None):
    """Return the minimum request frame length for the active definitions."""
    global _min_request_length_cache
    if languages is None:
        languages = fteproxy.defs.load_definitions()
    release = fteproxy.conf.getValue('fteproxy.defs.release')
    default_length = fteproxy.conf.getValue('fteproxy.default_length')
    cached = _min_request_length_cache
    if (
        cached is not None
        and cached[0] == release
        and cached[1] is languages
        and cached[2] == default_length
    ):
        return cached[3]
    request_lengths = [
        fteproxy.defs.getLength(lang)
        for lang in languages
        if not lang.endswith('response')
    ]
    min_len = min(request_lengths) if request_lengths else 0
    _min_request_length_cache = (release, languages, default_length, min_len)
    return min_len


class NegotiateCell(object):
    _CELL_SIZE = 64
    _PADDING_LEN = 32
    _PADDING_CHAR = b'\x00'
    _DATE_FORMAT = b'YYYYMMDD'

    def __init__(self):
        self._def_file = b""
        self._language = b""

    def setDefFile(self, def_file):
        if isinstance(def_file, str):
            def_file = def_file.encode('utf-8')
        self._def_file = def_file

    def getDefFile(self):
        if isinstance(self._def_file, bytes):
            return self._def_file.decode('utf-8')
        return self._def_file

    def setLanguage(self, language):
        if isinstance(language, str):
            language = language.encode('utf-8')
        self._language = language

    def getLanguage(self):
        if isinstance(self._language, bytes):
            return self._language.decode('utf-8')
        return self._language

    def toBytes(self):
        retval = b''
        retval += self._def_file
        retval += self._language
        retval = retval.rjust(NegotiateCell._CELL_SIZE, NegotiateCell._PADDING_CHAR)
        assert retval[:NegotiateCell._PADDING_LEN] == NegotiateCell._PADDING_CHAR * \
            NegotiateCell._PADDING_LEN
        return retval

    def fromBytes(self, negotiate_cell_bytes):
        assert len(negotiate_cell_bytes) == NegotiateCell._CELL_SIZE
        assert negotiate_cell_bytes[
            :NegotiateCell._PADDING_LEN] == NegotiateCell._PADDING_CHAR * NegotiateCell._PADDING_LEN
        negotiate_cell_bytes = negotiate_cell_bytes.strip(
            NegotiateCell._PADDING_CHAR)
        # 8==len(YYYYMMDD)
        def_file = negotiate_cell_bytes[:len(NegotiateCell._DATE_FORMAT)]
        language = negotiate_cell_bytes[len(NegotiateCell._DATE_FORMAT):]
        negotiate_cell = NegotiateCell()
        negotiate_cell.setDefFile(def_file)
        negotiate_cell.setLanguage(language)
        return negotiate_cell


class NegotiationManager(object):

    def __init__(self, K1, K2):
        self._negotiationComplete = False
        self._K1 = K1
        self._K2 = K2

    def _key(self):
        # libfte 0.4 requires an explicit 32-byte key; the old "key=None means
        # generate a random key" path is gone (and never interoperated across a
        # client/server pair anyway). Fall back to the configured shared key.
        if self._K1 and self._K2:
            return self._K1 + self._K2
        return fteproxy.conf.getValue('runtime.fteproxy.encrypter.key')

    def getNegotiationComplete(self):
        return self._negotiationComplete

    def _acceptNegotiation(self, data):

        languages = fteproxy.defs.load_definitions()
        if len(data) < _min_request_length(languages):
            raise NegotiationFailedException()

        # Try the configured upstream language first. The server otherwise scans
        # request-languages in definition order and attempts a decode against
        # each until one succeeds; the default is near the end of that list, so
        # every connection pays ~20 failed decodes before matching. A client and
        # server sharing config (the common case) now match on the first try,
        # while non-default clients still fall through to the full scan.
        preferred = fteproxy.conf.getValue('runtime.state.upstream_language')
        scan_order = ([preferred] if preferred in languages else []) + \
            [lang for lang in languages.keys() if lang != preferred]

        for incoming_language in scan_order:
            try:
                if incoming_language.endswith('response'):
                    continue

                incoming_regex = fteproxy.defs.getRegex(incoming_language)
                incoming_length = fteproxy.defs.getLength(
                    incoming_language)

                key = self._key()
                incoming_cipher = _make_cipher(incoming_regex, incoming_length, key)
                decoder = _record_decoder(incoming_cipher, key)

                decoder.push(data)
                negotiate_cell = decoder.pop(oneCell=True)
                NegotiateCell().fromBytes(negotiate_cell)

                return [negotiate_cell, decoder._buffer]
            except Exception as e:
                fteproxy.debug('Failed to decode first message as '+incoming_language+': '+str(e))

        raise NegotiationFailedException()

    def _init_encoders(self,
                       outgoing_regex, outgoing_length,
                       incoming_regex, incoming_length):

        encoder = None
        decoder = None

        key = self._key()

        if outgoing_regex != None and outgoing_length != -1:
            outgoing_cipher = _make_cipher(outgoing_regex, outgoing_length, key)
            encoder = _record_encoder(outgoing_cipher, key)

        if incoming_regex != None and incoming_length != -1:
            incoming_cipher = _make_cipher(incoming_regex, incoming_length, key)
            decoder = _record_decoder(incoming_cipher, key)

        return [encoder, decoder]

    def _makeNegotiationCell(self, encoder):
        negotiate_cell = NegotiateCell()
        def_file = fteproxy.conf.getValue('fteproxy.defs.release')
        negotiate_cell.setDefFile(def_file)
        language = fteproxy.conf.getValue('runtime.state.upstream_language')
        language = language[:-len('-request')]
        negotiate_cell.setLanguage(language)
        encoder.push(negotiate_cell.toBytes())
        data = encoder.pop()
        return data

    def makeClientNegotiationCell(self,
                                  outgoing_regex, outgoing_length,
                                  incoming_regex, incoming_length):
        [encoder, decoder] = self._init_encoders(
            outgoing_regex, outgoing_length, incoming_regex, incoming_length)
        return self._makeNegotiationCell(encoder)

    def doServerSideNegotiation(self, data):
        [negotiate_cell, remaining_buffer] = self._acceptNegotiation(data)

        negotiate = NegotiateCell().fromBytes(negotiate_cell)

        outgoing_language = negotiate.getLanguage() + '-response'
        incoming_language = negotiate.getLanguage() + '-request'

        outgoing_regex = fteproxy.defs.getRegex(outgoing_language)
        outgoing_length = fteproxy.defs.getLength(outgoing_language)
        incoming_regex = fteproxy.defs.getRegex(incoming_language)
        incoming_length = fteproxy.defs.getLength(incoming_language)

        [encoder, decoder] = self._init_encoders(
            outgoing_regex, outgoing_length, incoming_regex, incoming_length)

        decoder.push(remaining_buffer)

        return [encoder, decoder]


class FTEHelper(object):

    def _processRecv(self, data):
        retval = data
        if self._isServer and not self._negotiationComplete:
            try:
                self._preNegotiationBuffer_incoming.extend(data)
                if len(self._preNegotiationBuffer_incoming) < _min_request_length():
                    raise ChannelNotReadyException()
                [encoder, decoder] = self._negotiation_manager.doServerSideNegotiation(
                    self._preNegotiationBuffer_incoming)
                self._encoder = encoder
                self._decoder = decoder
                self._preNegotiationBuffer_incoming = bytearray()
                self._negotiationComplete = True
                retval = b''
            except Exception:
                raise ChannelNotReadyException()

        return retval

    def _processSend(self):
        retval = b''
        if self._isClient and not self._negotiationComplete:
            [encoder, decoder] = self._negotiation_manager._init_encoders(
                self._outgoing_regex,
                self._outgoing_length,
                self._incoming_regex,
                self._incoming_length)
            self._encoder = encoder
            self._decoder = decoder
            negotiation_cell = self._negotiation_manager._makeNegotiationCell(
                self._encoder)
            # The server creates a fresh decoder at seq 0 after consuming the
            # negotiation cell, so reset the reused encoder before data flows.
            self._encoder._seq = 0
            retval = negotiation_cell
            self._negotiationComplete = True
        return retval


class _FTESocketWrapper(FTEHelper, object):

    def __init__(self, _socket,
                 outgoing_regex=None, outgoing_length=-1,
                 incoming_regex=None, incoming_length=-1,
                 K1=None, K2=None,
                 negotiate=True):

        self._socket = _socket
        self._outgoing_regex = outgoing_regex
        self._outgoing_length = outgoing_length
        self._incoming_regex = incoming_regex
        self._incoming_length = incoming_length
        self._K1 = K1
        self._K2 = K2
        self._negotiate = negotiate

        self._negotiation_manager = NegotiationManager(K1, K2)
        self._incoming_buffer = b''
        self._preNegotiationBuffer_incoming = bytearray()

        if negotiate:
            # Standard relay mode: client sends negotiation cell, server waits for it
            self._negotiationComplete = False
            self._isServer = (outgoing_regex is None and incoming_regex is None)
            self._isClient = (outgoing_regex is not None and incoming_regex is not None)
        else:
            # No negotiation: both sides know the formats, set up encoders immediately
            self._negotiationComplete = True
            self._isServer = False
            self._isClient = False
            [self._encoder, self._decoder] = self._negotiation_manager._init_encoders(
                outgoing_regex, outgoing_length,
                incoming_regex, incoming_length)

    def fileno(self):
        return self._socket.fileno()

    def setsockopt(self, level, optname, value):
        return self._socket.setsockopt(level, optname, value)

    def getsockopt(self, level, optname, buflen=None):
        if buflen is None:
            return self._socket.getsockopt(level, optname)
        return self._socket.getsockopt(level, optname, buflen)

    def pending(self):
        """Return the number of decoded bytes available without a socket read."""
        return len(self._incoming_buffer)

    def recv(self, bufsize):
        """Read at most bufsize plaintext bytes, retaining any decoded surplus."""
        bufsize = operator.index(bufsize)
        if bufsize < 0:
            raise ValueError("negative buffersize in recv")
        if bufsize == 0:
            return b''

        data = self._incoming_buffer
        if not data:
            data = self._recv_plaintext(bufsize)

        if len(data) <= bufsize:
            self._incoming_buffer = b''
            return bytes(data)

        # A single record can hold 1 MiB. Keep a view so small reads don't
        # repeatedly copy the entire remaining plaintext.
        self._incoming_buffer = memoryview(data)[bufsize:]
        return bytes(data[:bufsize])

    def _recv_plaintext(self, bufsize):
        # A client that reads first must still send the negotiation cell.
        to_send = self._processSend()
        if to_send:
            self._socket.sendall(to_send)

        while True:
            # Even a one-byte read needs a complete record to decode.
            data = self._socket.recv(max(bufsize, 4096))
            if not data:
                if self._isServer and not self._negotiationComplete:
                    if self._preNegotiationBuffer_incoming:
                        fteproxy.warn(
                            'peer closed before negotiation completed: check '
                            'that both endpoints share the key, '
                            '--record-layer-mode, and the same fteproxy/libfte '
                            'line (0.4 is not wire-compatible with 0.3)')
                    else:
                        fteproxy.info('peer closed without sending anything')
                # A trailing partial record cannot complete after EOF.
                return b''
            try:
                data = self._processRecv(data)
            except ChannelNotReadyException:
                raise socket.timeout

            self._decoder.push(data)
            plaintext = self._decoder.pop()
            if plaintext:
                return plaintext

    def send(self, data):
        to_send = self._processSend()
        if to_send:
            self._socket.sendall(to_send)

        self._encoder.push(data)
        while True:
            to_send = self._encoder.pop()
            if not to_send:
                break
            self._socket.sendall(to_send)
        return len(data)

    def sendall(self, data):
        return self.send(data)

    def gettimeout(self):
        return self._socket.gettimeout()

    def settimeout(self, val):
        return self._socket.settimeout(val)

    def shutdown(self, flags):
        return self._socket.shutdown(flags)

    def close(self):
        return self._socket.close()

    def connect(self, addr):
        return self._socket.connect(addr)

    def accept(self):
        conn, addr = self._socket.accept()
        conn = _FTESocketWrapper(conn,
                                 self._outgoing_regex, self._outgoing_length,
                                 self._incoming_regex, self._incoming_length,
                                 self._K1, self._K2,
                                 self._negotiate)

        return conn, addr

    def bind(self, addr):
        return self._socket.bind(addr)

    def listen(self, N):
        return self._socket.listen(N)


def wrap_socket(sock,
                outgoing_regex=None, outgoing_length=-1,
                incoming_regex=None, incoming_length=-1,
                K1=None, K2=None,
                negotiate=True):
    """Wrap the existing socket ``sock`` in an fteproxy socket.

    ``recv(n)`` returns up to ``n`` plaintext bytes. Before calling ``select``,
    check ``pending()`` for decoded bytes already buffered by the wrapper.

    ``outgoing_regex`` sets the format of outgoing messages. Each outgoing
    covertext is exactly ``outgoing_length`` bytes. Use ``incoming_regex`` and
    ``incoming_length`` for the other direction.

    In libfte 0.4, the pattern and fixed covertext length determine capacity.
    Building the cipher raises ``fte.FormatCapacityError`` if even an empty
    message won't fit.

    The optional ``K1`` and ``K2`` arguments are 128-bit keys for FTE's AE
    scheme. Supply each as a 16-byte string. If you omit them, fteproxy
    uses ``runtime.fteproxy.encrypter.key`` from ``fteproxy.conf``. The
    built-in default is public. Always share a secret key.

    Both endpoints must use the same mode (``hybrid`` or ``format``).
    The setting is ``runtime.fteproxy.record_layer.mode`` in ``fteproxy.conf``.

    By default, ``negotiate=True`` keeps the relay's existing behavior.
    The client sends a negotiation cell to establish the format. Set
    ``negotiate=False`` if both sides already know the formats, as in the
    symmetric client/server examples.
    """

    assert K1 == None or len(K1) == 16
    assert K2 == None or len(K2) == 16

    socket_wrapped = _FTESocketWrapper(
        sock,
        outgoing_regex, outgoing_length,
        incoming_regex, incoming_length,
        K1, K2,
        negotiate)
    return socket_wrapped
