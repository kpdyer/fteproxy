# FTE chat example

The client and server exchange 10 rounds of messages. FTE encodes traffic
in both directions, using binary for the client and letters for the server.

## Quick start

```bash
# Terminal 1: Start server
python3 server.py

# Terminal 2: Run client
python3 client.py
```

## Sample output

### Server

```
FTE Chat Server
==================================================
Listening on port 50007
Client->Server format: binary (0s and 1s)
Server->Client format: letters (As and Bs)
==================================================

Waiting for client...
Client connected from ('127.0.0.1', 52431)

[Round 1/10]
  Client: Hi there! How are you?
  Server: Hello! Welcome to the FTE chat server.

[Round 2/10]
  Client: What does FTE stand for?
  Server: I'm doing great, thanks for asking!

...
```

### Client

```
FTE Chat Client
==================================================
Connecting to 127.0.0.1:50007
Client->Server format: binary (0s and 1s)
Server->Client format: letters (As and Bs)
==================================================

Connected!

[Round 1/10]
  Client: Hi there! How are you?
  Server: Hello! Welcome to the FTE chat server.

...
```

## What's on the wire

| Direction | Message | Encoded record |
|-----------|-------------|-------------------|
| Client -> Server | "Hi there!" | `0101101011101010110...` (520 bytes) + raw ciphertext |
| Server -> Client | "Hello!" | `ABBAABABBAABBABA...` (520 bytes) + raw ciphertext |

In the default `hybrid` mode, a 520-character covertext starts each record.
The message follows as raw authenticated ciphertext. To make the whole
stream binary or letters, set `format` mode on both sides before wrapping the
socket. `wrap_socket` has no argument for this setting.

```python
fteproxy.conf.setValue('runtime.fteproxy.record_layer.mode', 'format')
```

## Traffic flow

```
+------------+                      +------------+
|   Client   |                      |   Server   |
+------------+                      +------------+
      |                                   |
      |  "Hi there!" encoded as binary    |
      |  010110101110101011010110...       |
      |---------------------------------->|
      |                                   |
      |  "Hello!" encoded as A/B letters  |
      |  ABBAABABBAABBABABAAB...           |
      |<----------------------------------|
      |                                   |
     ...         (10 rounds)             ...
```

## Formats used

The client sends binary strings matching `^(0|1)+$` (`010110101110101...`).
The server replies with letters matching `^(A|B)+$` (`ABBAABABBAABAB...`).

## Customization

To change the wire format, edit the regular expressions in both files.

```python
# Look like lowercase words
CLIENT_TO_SERVER = '^([a-z]+ )+[a-z]+$'
SERVER_TO_CLIENT = '^([A-Z]+ )+[A-Z]+$'

# Look like hex
CLIENT_TO_SERVER = '^[0-9a-f]+$'
SERVER_TO_CLIENT = '^[0-9A-F]+$'
```

The client and server must use matching formats.
