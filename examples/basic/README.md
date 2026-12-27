# Basic fteproxy examples

Send a message through fteproxy to a local netcat listener. Use a separate
terminal for each step.

## Quick start

### 1. Start the server

```bash
python3 -m fteproxy --mode server --server_port 8080 --proxy_port 8081
```

### 2. Start a destination service

```bash
# Simple echo server using netcat
nc -l -k 8081
```

### 3. Start the client

```bash
python3 -m fteproxy --mode client --client_port 8079 --server_ip 127.0.0.1 --server_port 8080
```

### 4. Send data

```bash
echo "Hello, World!" | nc localhost 8079
```

You should see "Hello, World!" in terminal 2.

## What's happening

```
Your Traffic Flow:

  Terminal 4        Terminal 3           Terminal 1        Terminal 2
  +---------+      +-----------+        +-----------+     +---------+
  |  Your   |      | fteproxy  |        | fteproxy  |     | Actual  |
  |  App    |----->|  client   |=======>|  server   |---->| Service |
  |         |      |           |        |           |     |         |
  +---------+      +-----------+        +-----------+     +---------+
     :8079           Encodes              Decodes           :8081
                     traffic as           back to
                     HTTP-like            plaintext
                     patterns
```

Each record between the fteproxy client and server starts with a covertext
shaped like an HTTP request (client to server) or an HTTP response (server to
client). With the default `--record-layer-mode hybrid`, the rest of the record is
raw authenticated ciphertext. Set `--record-layer-mode format` on both sides
to put the whole stream in the format. In either mode, give both sides the
same `--key-file`. The built-in default key is public.
