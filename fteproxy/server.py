#!/usr/bin/env python3
# -*- coding: utf-8 -*-




import fteproxy.relay


class listener(fteproxy.relay.listener):

    def onNewIncomingConnection(self, socket):
        """Call ``fteproxy.wrap_socket`` without specifying formats so the client
        can negotiate the regular expressions in-band.
        """
        K1 = fteproxy.conf.getValue('runtime.fteproxy.encrypter.key')[:16]
        K2 = fteproxy.conf.getValue('runtime.fteproxy.encrypter.key')[16:]
        socket = fteproxy.wrap_socket(socket, K1=K1, K2=K2)

        return socket
