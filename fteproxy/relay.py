#!/usr/bin/env python3
# -*- coding: utf-8 -*-



import time
import socket
import threading

import fteproxy.conf
import fteproxy.network_io


class worker(threading.Thread):

    """Forward data from ``socket1`` to ``socket2`` until the connection closes.

    The listener starts two workers per connection, one in each direction.
    Each worker is a ``threading.Thread`` and begins forwarding on ``start()``.
    """

    def __init__(self, socket1, socket2):
        threading.Thread.__init__(self)
        self._socket1 = socket1
        self._socket2 = socket2
        self._running = False

    def run(self):
        """Forward data until ``fteproxy.network_io.recvall_from_socket``
        returns a false ``success`` flag, then close both sockets.
        """
        
        self._running = True
        try:
            throttle = fteproxy.conf.getValue('runtime.fteproxy.relay.throttle')
            while self._running:
                [success, _data] = fteproxy.network_io.recvall_from_socket(
                    self._socket1)
                if not success:
                    break
                if _data:
                    fteproxy.network_io.sendall_to_socket(self._socket2, _data)
                else:
                    time.sleep(throttle)
        except Exception as e:
            fteproxy.warn("fteproxy.worker terminated prematurely: " + str(e))
        finally:
            fteproxy.network_io.close_socket(self._socket1)
            fteproxy.network_io.close_socket(self._socket2)

    def stop(self):
        """Ask the worker to exit its forwarding loop."""
        self._running = False


class listener(threading.Thread):

    """Relay connections from ``local_ip:local_port`` to ``remote_ip:remote_port``.

    The listener calls ``onNewIncomingConnection`` on each incoming socket
    and ``onNewOutgoingConnection`` on each outgoing socket. Both hooks
    return the socket unchanged by default.
    """

    def __init__(self, local_ip, local_port,
                 remote_ip, remote_port):
        threading.Thread.__init__(self)

        self._running = False
        self._local_ip = local_ip
        self._local_port = local_port
        self._remote_ip = remote_ip
        self._remote_port = remote_port

    def _instantiateSocket(self):
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self._local_ip, self._local_port))
            self._sock.listen(fteproxy.conf.getValue('runtime.fteproxy.relay.backlog'))
            self._sock.settimeout(
                fteproxy.conf.getValue('runtime.fteproxy.relay.accept_timeout'))
        except Exception as e:
            fteproxy.fatal_error('Failed to bind to ' +
                            str((self._local_ip, self._local_port)) + ': ' + str(e))

    def run(self):
        """Bind to ``local_ip:local_port`` and forward all connections to
        ``remote_ip:remote_port``.
        """
        self._instantiateSocket()

        self._running = True
        while self._running:
            conn = new_stream = None
            try:
                conn, _ = self._sock.accept()

                new_stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                timeout = fteproxy.conf.getValue('runtime.fteproxy.relay.socket_timeout')
                new_stream.settimeout(timeout)
                new_stream.connect((self._remote_ip, self._remote_port))

                # Disable Nagle's algorithm on both hops. Waiting to combine
                # small encoded cells can add up to ~40 ms of latency.
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                new_stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                conn = self.onNewIncomingConnection(conn)
                new_stream = self.onNewOutgoingConnection(new_stream)

                conn.settimeout(timeout)

                w1 = worker(conn, new_stream)
                w2 = worker(new_stream, conn)
                w1.start()
                w2.start()
                # Both workers now own the sockets.
                conn = new_stream = None
            except socket.timeout:
                continue
            except socket.error as e:
                if conn is None and not self._running:
                    # stop() closed the listener while accept() was waiting.
                    break
                fteproxy.warn('socket.error in fteproxy.listener: ' + str(e))
                continue
            except Exception as e:
                fteproxy.warn('exception in fteproxy.listener: ' + str(e))
                break
            finally:
                if conn is not None:
                    fteproxy.network_io.close_socket(conn)
                if new_stream is not None:
                    fteproxy.network_io.close_socket(new_stream)

    def stop(self):
        """Terminate the thread and stop listening on ``local_ip:local_port``.
        """
        self._running = False
        fteproxy.network_io.close_socket(self._sock)

    def onNewIncomingConnection(self, socket):
        """Return the incoming socket unchanged by default."""

        return socket

    def onNewOutgoingConnection(self, socket):
        """Return the outgoing socket unchanged by default."""

        return socket
