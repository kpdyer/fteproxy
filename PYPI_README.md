# fteproxy

[![Tests](https://github.com/kpdyer/fteproxy/actions/workflows/tests.yml/badge.svg)](https://github.com/kpdyer/fteproxy/actions/workflows/tests.yml)
[![PyPI version](https://img.shields.io/pypi/v/fteproxy.svg)](https://pypi.org/project/fteproxy/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

fteproxy uses Format-Transforming Encryption (FTE) at the transport layer
to resist keyword filtering, censorship, and discriminatory routing policies.

## Installation

```bash
pip install fteproxy
```

> **0.4 is not wire-compatible with 0.3.x.** Upgrade both endpoints together.
> Use the same `--record-layer-mode` and the same key (`--key` or `--key-file`)
> on both sides. The built-in default key is public.

## Quick start

### Server

```bash
python3 -m fteproxy --mode server --server_ip 0.0.0.0 --server_port 8080 --proxy_ip 127.0.0.1 --proxy_port 8081
```

### Client

```bash
python3 -m fteproxy --mode client --client_ip 127.0.0.1 --client_port 8079 --server_ip <server-ip> --server_port 8080
```

## How it works

```
[Application] <-> [fteproxy client] <--FTE encoded--> [fteproxy server] <-> [Destination]
```

fteproxy encodes traffic to match regular expressions you choose. To a network
filter, the result looks like allowed traffic such as HTTP.

By default, each record starts with a covertext in the chosen format. The rest
is raw authenticated ciphertext (`--record-layer-mode hybrid`).
`--record-layer-mode format` puts every byte in the format at much lower
throughput.

## Links

- [Homepage and documentation](https://github.com/kpdyer/fteproxy)
- [Protocol Misidentification Made Easy with Format-Transforming Encryption](https://kpdyer.com/publications/ccs2013-fte.pdf) (CCS 2013)

## License

MIT License
