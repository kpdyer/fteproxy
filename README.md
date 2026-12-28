# fteproxy

[![Tests](https://github.com/kpdyer/fteproxy/actions/workflows/tests.yml/badge.svg)](https://github.com/kpdyer/fteproxy/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![PyPI version](https://img.shields.io/pypi/v/fteproxy.svg)](https://pypi.org/project/fteproxy/)

[Homepage and source code](https://github.com/kpdyer/fteproxy) · [CCS 2013 paper](https://kpdyer.com/publications/ccs2013-fte.pdf)

## Overview

fteproxy relays data streams such as web traffic. It uses Format-Transforming
Encryption [1] to encode messages that match a regular expression you choose.
This transport-layer protection helps resist keyword filtering, censorship
and discriminatory routing policies. fteproxy was presented at CCS 2013.

> **fteproxy 0.4 is not wire-compatible with 0.3.x.** Upgrade both endpoints
> together, give both the same key, and see [Upgrading to 0.4.0](#upgrading-to-040).

[1] [Protocol Misidentification Made Easy with Format-Transforming Encryption](https://kpdyer.com/publications/ccs2013-fte.pdf), Kevin P. Dyer, Scott E. Coull, Thomas Ristenpart and Thomas Shrimpton

## Requirements

- Python 3.10 or higher
- [libfte](https://github.com/kpdyer/libfte) 0.4.x (`fte>=0.4.0,<0.5.0`) and
  `cryptography` (declared directly as `>=42.0`; `fte>=0.4.1` requires
  `cryptography>=50.0.0`), both installed automatically by `pip`. `cryptography`
  is a compiled package. PyPI has wheels for every supported platform.

## Installation

### From PyPI

```bash
pip install fteproxy
```

### From source

```bash
git clone https://github.com/kpdyer/fteproxy.git
cd fteproxy
pip install -e ".[test]"
```

The `[test]` extra installs `pytest` and `pytest-timeout`. To run fteproxy
without the test tools, use `pip install -e .`. `pyproject.toml` lists all
dependencies. There is no `requirements.txt`.

## Usage

### Architecture

The client encodes traffic for the server. The server decodes it and
forwards it to the destination.

```
[Application] <-> [fteproxy client] <--FTE encoded--> [fteproxy server] <-> [Destination]
```

### Start the server

```bash
python3 -m fteproxy --mode server --server_ip 0.0.0.0 --server_port 8080 --proxy_ip 127.0.0.1 --proxy_port 8081
```

The server listens for FTE-encoded connections on port 8080 and forwards
decoded traffic to 127.0.0.1:8081.

### Start the client

```bash
python3 -m fteproxy --mode client --client_ip 127.0.0.1 --client_port 8079 --server_ip <server-ip> --server_port 8080
```

The client listens for plaintext connections on port 8079 and forwards
FTE-encoded traffic to the server.

Use the same key (`--key` or `--key-file`) and `--record-layer-mode` on both
sides. The built-in default key is public. fteproxy warns you when you use it.

### Record-layer modes

Every record starts with a covertext in the format you choose.
`--record-layer-mode` controls what follows it.

- In `hybrid` mode (the default), only the fixed-length header matches the
  target protocol. The rest of the record is raw authenticated ciphertext.
  Throughput reaches hundreds of MB/s.
- In `format` mode, every byte matches the format, so the whole stream is
  indistinguishable from the protocol. This mode is for deployments facing
  entropy or statistical detectors. Throughput is well under 1 MB/s.

### Command line options

| Option | Description | Default |
|--------|-------------|---------|
| `--mode` | Relay mode (client or server) | client |
| `--upstream-format` | Client-to-server format name (see `fteproxy/defs/20260110.json`) | manual-http-request |
| `--downstream-format` | Server-to-client format name | manual-http-response |
| `--record-layer-mode` | `hybrid` or `format` (see [Record-layer modes](#record-layer-modes)). Use the same mode on both endpoints. | hybrid |
| `--release` | Definitions file to use, as YYYYMMDD | 20260110 |
| `--client_ip` | Client-side listening IP | 127.0.0.1 |
| `--client_port` | Client-side listening port | 8079 |
| `--server_ip` | Server-side listening IP | 127.0.0.1 |
| `--server_port` | Server-side listening port | 8080 |
| `--proxy_ip` | Forwarding-proxy listening IP | 127.0.0.1 |
| `--proxy_port` | Forwarding-proxy listening port | 8081 |
| `--key` | Shared secret (64 hex characters). Use the same secret on both endpoints. The public default gives no protection. | Public default (warns) |
| `--key-file` | Path to a file containing the key (64 hex characters). Mutually exclusive with `--key`. | |
| `--quiet` | Suppress output | false |
| `--stop` | Shut down the running daemon for `--mode` | |
| `--version` | Show version and exit | |

### Supplying the key from a file

Passing the key with `--key` puts it in your shell history and exposes it in
process listings such as `ps aux`. To keep it out of both, save it in a file
and use `--key-file`.

```bash
# Generate a random 64-hex-character (32-byte) key
python3 -c "import secrets; print(secrets.token_hex(32))" > fteproxy.key
chmod 600 fteproxy.key
```

Start the client and server with `--key-file` and the same key.

```bash
python3 -m fteproxy --mode server --key-file fteproxy.key --server_ip 0.0.0.0 --server_port 8080 --proxy_ip 127.0.0.1 --proxy_port 8081
python3 -m fteproxy --mode client --key-file fteproxy.key --client_ip 127.0.0.1 --client_port 8079 --server_ip <server-ip> --server_port 8080
```

The file must contain exactly 64 hexadecimal characters (a trailing newline is
ignored). `--key` and `--key-file` cannot be used together.

### Python API

`fteproxy.wrap_socket(sock, outgoing_regex=..., outgoing_length=..., incoming_regex=..., incoming_length=...)`
turns any TCP socket into an FTE socket. The [`examples/`](examples/README.md)
directory has programmatic, chat, file-transfer and integration examples.

## Upgrading to 0.4.0

Upgrade both endpoints together. fteproxy 0.4.0 uses libfte 0.4 (`fte.FTE`)
and a wire format that's incompatible with 0.3.x. Negotiation fails if you
pair a 0.3 client with a 0.4 server or vice versa. The server logs a warning
and the client times out.

- Install `fte>=0.4.0,<0.5.0` (`fteproxy` declares `cryptography>=42.0`
  directly, while `fte>=0.4.1` requires `cryptography>=50.0.0`).
- Generate a 32-byte key for libfte 0.4
  (`python3 -c "import secrets; print(secrets.token_hex(32))"`).
  Give both sides the same key. If you omit both `--key` and `--key-file`,
  fteproxy uses its public default key and warns at startup.
- Set the new `--record-layer-mode` option to the same value on both endpoints.
  Choose `hybrid` (the default) or `format`.

### API changes

In `wrap_socket`, replace `outgoing_fixed_slice=` and `incoming_fixed_slice=`
with `outgoing_length=` and `incoming_length=`, respectively.
`fteproxy.defs.getFixedSlice` is now `getLength`. In the definitions JSON,
rename the key `"fixed_slice"` to `"length"`. If you used `fte.Encoder`
directly, switch to `fte.FTE` (see
[libfte's README](https://github.com/kpdyer/libfte#readme)).

### Format changes

Twenty low-capacity formats now use longer covertexts. For example, `binary`
grew from 256 to 1032 bytes, and `ip-address` and `timestamp` grew from 64
to 312 bytes. See `fteproxy/defs/20260110.json` for the full list.

Four patterns changed to match libfte 0.4's stricter regex dialect.
`\C` became `.`, and `manual-http-request` paths no longer allow a backslash.
The default `manual-http-*` formats still use length 256. Each request covertext
carries 150 bytes and each response covertext carries 192 bytes.

See [SECURITY.md](SECURITY.md) for the security model, including what the
record layer does and does not authenticate.

## Testing

```bash
python -m pytest fteproxy/tests/ -v
```

## License

See [LICENSE](LICENSE) for the MIT License.

## Author

Kevin P. Dyer (kpdyer@gmail.com)
