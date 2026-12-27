# Integration examples

Use fteproxy with SSH, an HTTP proxy, netcat or socat.

## SSH over FTE

Tunnel SSH connections through fteproxy so they look like HTTP traffic.

### Server side

```bash
# Terminal 1: Start fteproxy server (forwards to local SSH)
python3 -m fteproxy --mode server --server_port 8080 --proxy_ip 127.0.0.1 --proxy_port 22

# Make sure sshd is running on port 22
```

### Client side

```bash
# Terminal 1: Start fteproxy client
python3 -m fteproxy --mode client --client_port 8079 --server_ip <server-ip> --server_port 8080

# Terminal 2: Connect via SSH through fteproxy
ssh -p 8079 user@localhost
```

## HTTP proxy over FTE

### Server side

```bash
# Start a simple HTTP proxy (e.g., tinyproxy) on port 8888
# Then start fteproxy to expose it:
python3 -m fteproxy --mode server --server_port 8080 --proxy_port 8888
```

### Client side

```bash
# Start fteproxy client
python3 -m fteproxy --mode client --client_port 8079 --server_ip <server-ip> --server_port 8080

# Use curl with the proxy
curl -x http://localhost:8079 https://example.com
```

## Netcat file transfer

### Receiver side

```bash
# Terminal 1: Start fteproxy server
python3 -m fteproxy --mode server --server_port 8080 --proxy_port 9999

# Terminal 2: Wait for file with netcat
nc -l 9999 > received_file.txt
```

### Sender side

```bash
# Terminal 1: Start fteproxy client
python3 -m fteproxy --mode client --client_port 8079 --server_ip <server-ip> --server_port 8080

# Terminal 2: Send file
cat myfile.txt | nc localhost 8079
```

## Key

Always supply your own shared key on both sides. The built-in default key
is public, and fteproxy warns at startup if you use it. Prefer `--key-file`
to keep the key out of shell history and `ps` output.

```bash
# Generate a random 64-character hex key
openssl rand -hex 32 > fteproxy.key
chmod 600 fteproxy.key

# Server
python3 -m fteproxy --mode server --key-file fteproxy.key --server_port 8080 --proxy_port 8081

# Client (the SAME key file)
python3 -m fteproxy --mode client --key-file fteproxy.key --server_ip <server-ip> --server_port 8080
```

## Chaining with socat

Use socat to forward traffic from a Unix socket through fteproxy.

```bash
# Forward from a Unix socket through fteproxy
socat UNIX-LISTEN:/tmp/fte.sock,fork TCP:localhost:8079
```
