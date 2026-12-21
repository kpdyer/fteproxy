#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import select
import socket


def sendall_to_socket(sock, data):
    """Given a socket ``sock`` and ``msg`` does a best effort to send
    ``msg`` on ``sock`` as quickly as possible.
    """

    return sock.sendall(data)


def recvall_from_socket(sock,
                        bufsize=2 ** 18,
                        select_timeout=0.1):
    """Return [is_alive, data] for one read from a raw or wrapped socket.

    A timeout leaves the socket alive with no data. EOF and other socket
    errors end the stream.
    """

    try:
        # A wrapped socket may still have decoded bytes after the underlying
        # socket has been drained. select() cannot see those bytes.
        pending = getattr(sock, 'pending', None)
        if not (pending and pending()):
            readable, _, _ = select.select([sock], [], [sock], select_timeout)
            if not readable:
                return [True, b'']
        data = sock.recv(bufsize)
        return [bool(data), data]
    except socket.timeout:
        return [True, b'']
    except OSError:
        return [False, b'']


def close_socket(sock, lock=None):
    """Given socket ``sock`` closes the socket for reading and writing.
    If the optional ``lock`` parameter is provided, protects all accesses
    to ``sock`` with ``lock``.
    """

    try:
        if lock is not None:
            with lock:
                sock.close()
        else:
            sock.close()
    except:
        pass
