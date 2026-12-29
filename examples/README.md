# fteproxy examples

These examples show how to relay traffic with fteproxy, compare formats,
and use the Python API. Run each command from the directory named in its
section.

## What is fteproxy?

fteproxy encodes your network traffic to look like a format you choose.

```
[Your App] --> [fteproxy client] ==> [fteproxy server] --> [destination]
               (encodes traffic)     (decodes traffic)

Traffic between client and server looks like:
- random words
- HTTP requests
- SSH banners
- hex strings
- anything you want!
```

By default (`--record-layer-mode hybrid`), only the covertext at the start
of each record matches the chosen format. The rest is raw authenticated
ciphertext. To put every byte in the format, set `--record-layer-mode format`
on both endpoints. This is much slower. See the main README.

## Directory structure

```
examples/
|
|-- basic/                  Getting started
|   |-- README.md
|   |-- start_server.sh     Start a server
|   +-- start_client.sh     Start a client
|
|-- chat/                   Echo server demo
|   |-- README.md
|   |-- server.py           FTE-wrapped echo server
|   +-- client.py           FTE-wrapped echo client
|
|-- formats/                Output format demos
|   |-- README.md
|   |-- comparison_demo.py  Compare all formats side-by-side
|   |-- words_demo.py       Traffic as English-like words
|   +-- http_demo.py        Traffic as HTTP requests
|
|-- programmatic/           Python API examples
|   |-- README.md
|   |-- simple_encoder.py   Direct encoding (no sockets)
|   |-- echo_server.py      Socket wrapper server
|   |-- echo_client.py      Socket wrapper client
|   |-- format_demo.py      All formats demonstration
|   |-- custom_format.py    Create your own formats
|   +-- file_transfer.py    Send files over FTE
|
|-- integration/            Tool integration
|   |-- README.md
|   |-- ssh_tunnel.sh       SSH over FTE
|   |-- web_proxy.sh        Web browsing over FTE
|   +-- secure_chat.py      Encrypted chat app
|
+-- netcat/                 Quick demo
    |-- README.md
    +-- demo.sh             One-command demo
```

## Basic examples

Run the scripts in `basic/`.

### start_server.sh

The server listens for FTE-encoded connections on port 8080 and forwards
decoded traffic to port 8081.

```bash
./start_server.sh
```

### start_client.sh

The client listens for plaintext on port 8079 and sends FTE-encoded traffic
to the server.

```bash
./start_client.sh [server-ip]
```

### Try it out

```bash
# Terminal 1: Start server
./start_server.sh

# Terminal 2: Start a service (e.g., netcat)
nc -l 8081

# Terminal 3: Start client
./start_client.sh

# Terminal 4: Send data
echo "Hello through FTE!" | nc localhost 8079
```

## Chat examples

The echo server and client in `chat/` use `fteproxy.wrap_socket()`.

### How it works

```python
import socket
import fteproxy

# Create a regular socket
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

# Wrap it with FTE encoding
sock = fteproxy.wrap_socket(sock,
    outgoing_regex="^[a-z]+$",      # Send as lowercase letters
    outgoing_length=256,
    incoming_regex="^[A-Z]+$",      # Receive as UPPERCASE
    incoming_length=256,
    negotiate=False)

# Use normally - encoding is transparent!
sock.connect(("localhost", 50007))
sock.sendall(b"Hello!")
```

### Try it out

```bash
# Terminal 1
python3 server.py

# Terminal 2
python3 client.py
```

## Format examples

The scripts in `formats/` encode the same data in different formats.

### comparison_demo.py

Compare all the formats side by side.

```bash
python3 comparison_demo.py
```

The script prints the first 50 characters of each 1024-byte covertext.

```
Secret message: Hello, World!

Format       | Sample Output                                      | Status
----------------------------------------------------------------------
Lowercase    | aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | [OK]
Uppercase    | AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA | [OK]
Digits       | 00000000000000000000000000000000000000000000000000 | [OK]
Hex          | 00000000000000000000000000000000000000000000000000 | [OK]
Words        | a a a a a a a a a a a a a a a a a a a a a a a a a  | [OK]
Binary       | 00000000000000000000000000000000000000000000000000 | [OK]
Base64       | ++++++++++++++++++++++++++++++++++++++++++++++++++ | [OK]
URL Path     | /0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0/0 | [OK]
CSV          | 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, | [OK]
```

The repeated characters at the start come from unused capacity. A raw
libfte covertext is always exactly `length` bytes, and a 13-byte message
fills only the end of it. fteproxy's record layer adds random padding to
capacity, so the entire covertext looks like random text in the chosen
format. See [`formats/README.md`](formats/README.md).

### words_demo.py

```bash
python3 words_demo.py
```

Your "Secret message" becomes 256 bytes of space-separated words
(`a a a ... a xkq mfj ...`). The repeated words at the start come from
unused capacity.

### http_demo.py

```bash
python3 http_demo.py
```

Your "Secret message" becomes a 256-byte HTTP request such as
`GET /...0009tD5BiJuMayS7XNqfFDcgvFHK3UbyIuRDkYSpg5Y1 HTTP/1.1\r\n\r\n`.
The leading zeros also come from unused capacity.

## Programmatic examples

The Python API examples are in `programmatic/`.

### simple_encoder.py

Encode and decode a message with FTE without opening a socket.

```python
import os
import fte

key = os.urandom(32)  # share a real secret between endpoints
cipher = fte.FTE(output_format=fte.RegexFormat("^[a-z]+$", length=256), key=key)
ciphertext = cipher.encrypt(b"Secret!")   # 256 lowercase letters
plaintext = cipher.decrypt(ciphertext)
```

```bash
python3 simple_encoder.py
```

### echo_server.py / echo_client.py

Run the echo server and client with `fteproxy.wrap_socket()`.

```bash
# Terminal 1
python3 echo_server.py

# Terminal 2
python3 echo_client.py
```

### format_demo.py

Compare all available formats.

```bash
python3 format_demo.py
```

### custom_format.py

Define your own formats with regular expressions.

```bash
python3 custom_format.py
```

For example, regular expressions can make traffic look like any of the following.

- Domain names (`example.com`)
- Email addresses (`user@host.com`)
- Key-value pairs (`key=value`)
- HTTP requests (`GET /path HTTP/1.1`)
- Timestamps (`12:34:56`)

### file_transfer.py

The receiver saves verified files in its current directory and refuses to
overwrite an existing file. Use separate directories when testing locally.

```bash
# Terminal 1: Receive in a new directory
mkdir received && cd received
python3 ../file_transfer.py receive

# Terminal 2: Send
python3 file_transfer.py send myfile.txt
```

## Integration examples

The scripts in `integration/` use fteproxy with SSH, a web proxy and chat.

### ssh_tunnel.sh

Tunnel SSH through FTE so it looks like random text.

```bash
# On server (where sshd is running)
./ssh_tunnel.sh server

# On client
./ssh_tunnel.sh client server-ip

# Then connect normally
ssh -p 8079 user@localhost
```

### web_proxy.sh

Tunnel web traffic through FTE.

```bash
# On server (with a proxy like tinyproxy on port 8888)
./web_proxy.sh server

# On client
./web_proxy.sh client server-ip

# Use with curl
curl -x http://localhost:8079 https://example.com
```

### secure_chat.py

Run an encrypted chat session in two terminals.

```bash
# Terminal 1
python3 secure_chat.py server

# Terminal 2
python3 secure_chat.py client 127.0.0.1

# Start chatting!
```

## Netcat demo

### demo.sh

Run this command in `netcat/`.

```bash
./demo.sh
```

The script starts the FTE server on port 8080, the FTE client on port 8079
and a netcat listener on port 8081. Send a message from another terminal.

```bash
echo "Hello, FTE!" | nc localhost 8079
```

The message follows this path.

```
You --> :8079 --> [FTE encode] --> :8080 --> [FTE decode] --> :8081 --> netcat
```

## Available formats

Each built-in format in `fteproxy/defs/20260110.json` has two names.
Pass `<name>-request` to `--upstream-format` for client-to-server traffic and
`<name>-response` to `--downstream-format` for server-to-client traffic.

The format fixes the size of each covertext in bytes (`length`). Most formats
use 256 bytes. `binary` uses 1032, `ip-address` and `timestamp` use 312, and
the other structured formats use between 176 and 232. `manual-http` (the
default) and `dummy` omit `length` in the JSON and default to 256 bytes via
`fteproxy.default_length` (`manual-http-request` carries 150 plaintext bytes,
`manual-http-response` carries 192, and `dummy-*` carries 227).

| Format | Output | Example |
|--------|------------------|---------|
| `lowercase` | Random letters | `xkwqprmstyz` |
| `uppercase` | CAPITAL LETTERS | `XKWQPRMSTYZ` |
| `alphanumeric` | Letters and digits (`256` B) | `a7B2kQ9mX1` |
| `words` | English-like text | `hello world foo` |
| `sentences` | Sentences with periods | `Hello world.` |
| `digits` | Numbers | `8675309420` |
| `hex` | Hexadecimal | `a1b2c3d4e5f6` |
| `base64` | Base64 characters | `SGVsbG8gV29ybGQ` |
| `binary` | Binary (0s and 1s) | `01101000011001` |
| `csv` | Comma-separated | `foo,bar,baz` |
| `key-value` | Key/value pair (`176` B) | `foo=Bar123` |
| `ip-address` | IP addresses | `192.168.1.1` |
| `timestamp` | Colon-separated digits (`312` B) | `12:34:56` |
| `domain` | Domain names | `example.com` |
| `email-simple` | Email addresses | `user@host.com` |
| `url-path` | URL paths | `/api/v1/users` |
| `http-simple` | HTTP requests | `GET /page HTTP/1.1` |
| `manual-http` | Default HTTP request/response (default `256` B; 150/192 B plaintext) | `GET /path HTTP/1.1` |
| `ssh` | SSH banners | `SSH-2.0-OpenSSH` |
| `smtp` | SMTP commands | `EHLO mail.com` |
| `ftp` | FTP responses | `220 ftp.com ready` |
| `tls-sni` | TLS SNI style | `www.example.com` |
| `dummy` | Arbitrary bytes matching `^.+$` (default `256` B; 227 B plaintext) | `any bytes` |

## Use cases

- Make traffic look like an allowed protocol to get past traffic filters.
- Protect privacy by disguising patterns that would allow traffic analysis.
- Test firewall rules and network policies.
- Experiment with traffic transformation techniques.

## More information

- [Main README](../README.md)
- [Homepage](https://github.com/kpdyer/fteproxy)
- [Protocol Misidentification Made Easy with FTE](https://kpdyer.com/publications/ccs2013-fte.pdf)
