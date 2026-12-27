# Netcat demo

Send a message through fteproxy with netcat.

## Quick start

```bash
# Terminal 1: Start the demo
./demo.sh

# Terminal 2: Send a message
echo "Hello, FTE!" | nc localhost 8079
```

## What it does

```
Traffic Flow:

  Terminal 2          Terminal 1 (demo.sh)
  +--------+    +------------+    +------------+    +---------+
  |  You   |--->| FTE Client |===>| FTE Server |--->| netcat  |
  |  (nc)  |    |   :8079    |    |   :8080    |    |  :8081  |
  +--------+    +------------+    +------------+    +---------+
                |            |    |            |
                | plaintext  |    | FTE encoded|    plaintext
```

The FTE client and server encode traffic to look like random characters
that match a regular expression. This makes it harder to recognize the
connection as proxy traffic.

## Ports

| Port | Purpose |
|------|---------|
| 8079 | Connect to the FTE client here |
| 8080 | FTE server listens here (internal) |
| 8081 | Final destination (netcat listener) |

## Cleanup

Press `Ctrl+C` to stop the demo. The script stops all its background processes.
