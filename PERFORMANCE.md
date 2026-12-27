# fteproxy performance analysis

[`benchmark.py`](benchmark.py) measured loopback performance on an Apple M3 Pro
running macOS and Python 3.14.7. The tests ran on the same machine on
2026-09-02 using fteproxy 0.4.0 with `fte` 0.4.0 (the 0.4 release tree)
and fteproxy 0.3.1 with `fte` 0.3.0. A plain TCP relay with the same two
hops isolated the cost of Format-Transforming Encryption.
All figures are measurements unless marked *estimated*.

Run these commands to reproduce the measurements.

```bash
pip install -e .                       # needs fte>=0.4.0,<0.5.0
python3 benchmark.py --baseline        # default 6 scenarios
python3 benchmark.py --scenarios lan --sizes 64K 1M 8M --repeat 2 --baseline
python3 benchmark.py --scenarios lan --sizes 8M --direction upload --no-latency --no-setup
python3 benchmark.py --scenarios lan --sizes 64K 1M --record-layer-mode format
```

<a name="tldr"></a>

## Results

On links up to about 25 Mbit/s, the network limited throughput. fteproxy
matched raw TCP on these links in both 0.3 and 0.4. The differences below
matter on LAN and datacenter links and for interactive traffic.

On a LAN, the 0.4 record layer was 5–7x faster than 0.3.1 for bulk transfers.
An 8 MB echo went from 0.7 to 4.6 Gbit/s, about 75% of plain TCP throughput.
Interactive overhead fell by a factor of 3. A 64 B round trip took 0.5 ms,
down from 1.5 ms. The fixed cost per record fell from ~0.9 ms to ~0.17 ms
per round trip. The body now uses OpenSSL AES-CTR+HMAC in place of a
big-integer frame.

The relay loop and the GIL now limit throughput. The record layer alone
handles 650–950 MB/s (5–7.5 Gbit/s) per direction. The relay uses two threads
per connection and reaches ~4.6 Gbit/s on the echo test.

Reserve `format` mode for interactive traffic. Its round-trip time is close to
`hybrid` (0.7 vs 0.5 ms), but bulk throughput is only 4–7 Mbit/s. Formatting
every byte means running the DFA once per ~140 bytes instead of once per record.

libfte 0.3 cached DFA tables globally, so building an encoder cost nothing.
libfte 0.4 has no cache and compiles a DFA for each `RegexFormat` (0.5–1.5 ms).
fteproxy now caches one cipher per pattern, length and key in `_make_cipher`.
Connection setup fell from 8–12 ms to ~1 ms. Before these changes, a connection
that closed before negotiation took 64–100% of the server's CPU.

The relay still polls with `select` and a throttle, as in 0.3. Keep the
throttle in place. A dropped link can still leave an application connection
stuck (see [Resilience](#resilience-when-a-link-drops-mid-transfer)).

## Measured data (LAN, loopback)

| metric | plain TCP | 0.3.1 | 0.4 hybrid (default) | 0.4 format |
|---|---:|---:|---:|---:|
| connection setup p50 | – | 2.7–3.3 ms | 1.1 ms | ~1 ms |
| RTT 64 B p50 (p90) | 0.15 (0.28) ms | 1.5–1.7 ms | 0.51 (0.55) ms | 0.73 (0.92) ms |
| 64 KB echo | 413–1225 Mbit/s | 113–144 Mbit/s | 557 Mbit/s | 4.4 Mbit/s |
| 1 MB echo | 2596 Mbit/s | 452–522 Mbit/s | 2540 Mbit/s | 7.3 Mbit/s |
| 8 MB echo | 6071 Mbit/s | 655–700 Mbit/s | 4626 Mbit/s | – |
| 8 MB upload (one direction) | – | 1069–1275 Mbit/s | 4412 Mbit/s | – |

The ranges show the spread between two runs. The 64 KB transfer includes
connection setup and negotiation, so it varied the most. The plain TCP result
differed by a factor of 3. The table omits shaped links (broadband at 25 Mbit/s
and slower), where fteproxy matched plain TCP within measurement noise, as in 0.3.

### Record layer alone (no sockets), `manual-http-request`/`-response`

The release review measured the median time to encrypt and decrypt a message
with `fteproxy.record_layer` on the same machine.

| message | 0.3.1 | 0.4 hybrid | 0.4 format | wire expansion 0.3.1 → 0.4 hybrid / format |
|---|---:|---:|---:|---:|
| 64 B | 0.07–0.21 MB/s (0.9 ms/record) | 0.38–0.53 MB/s (0.17 ms) | 0.40–0.65 MB/s | 4.0x → 5.4x / 4.0x |
| 4 KiB | 4.5–11.7 MB/s | 23–33 MB/s | 0.9–1.9 MB/s | 1.03x → 1.07x / 1.81x |
| 256 KiB | 75–88 MB/s | 657–713 MB/s | 0.9–1.8 MB/s | 1.001x → 1.001x / 1.75x |
| 1 MiB | 75–89 MB/s | 920–960 MB/s | 1.0–1.8 MB/s | 1.000x → 1.000x / 1.75x |

The pairs reflect the different capacities of the request and response formats.

## Where the time goes (0.4, `hybrid`)

```
app → [client relay] ──FTE──→ [server relay] → dest
        worker thread pair         worker thread pair
        _FTESocketWrapper.send     _FTESocketWrapper.recv
        = record_layer.Encoder     = record_layer.Decoder
          per record:                per record:
          1 sealed header            1 header rank+verify   ~0.07–0.08 ms
            (DFA unrank, AE)         + body HMAC-SHA256 verify + AES-CTR
          + body AES-CTR + HMAC        ~0.43 ms/MiB (HMAC is ~78% of it)
```

Each record has a 256-byte formatted header and a raw body.
`network_io.recvall_from_socket` passes at most `2**18` bytes to `send()` per
read. This limits the relay to 256 KiB per record, well below the 1 MiB body
cap. One header per record costs ~0.08 ms, or about 0.33 ms/MiB (*estimated*
~40% of the time the record layer spends encoding).

Sealing (random padding to capacity), per-record `Cipher` construction, buffer
concatenation and slicing the body and remainder each take under 1% of the
time per record.

One 64 B interactive message needs a 256-byte header and a 92-byte body
(348 B, 5.4x expansion). Version 0.3 and `format` mode send 256 B.
In `format` mode the DFA ranks or unranks every ~140 bytes of payload
(~0.16 ms), limiting throughput to 4–7 Mbit/s.

<a name="improvements-landed-in-04"></a>

## What changed in 0.4

- The hybrid record layer uses OpenSSL authenticated encryption for the body.
  Cost per record fell from 0.9 to 0.17 ms. Bulk throughput in the record
  layer rose from 75 to 650–950 MB/s.
- `_make_cipher` caches ciphers by pattern, length and key. Setup time fell
  from 8–12 ms to ~1 ms, and the negotiation scan on a failed connection
  went from 6 ms to no measurable cost.
- The decoder now decrypts each pending header once. A 256 KiB record arrives
  in ~3 reads. Ranking and verifying the same header on every read wasted
  two header decryptions per record, more than the cost of the body itself.
  Removing that work improved 8 MB echo throughput by 30%.
- When a peer closes before negotiation, the relay now reports EOF and stops
  polling. Without this change, a single dead connection (a port scan, a
  health check or an active probe) used 64% of a core on 0.4. Five saturated
  the core and pushed median RTT to 65 ms.

As in 0.3, both relay hops use `TCP_NODELAY`, the record layer handles buffers
in O(n) time and negotiation tries the configured `--upstream-format` first.

<a name="remaining-levers-ranked-by-impact--effort"></a>

## Possible improvements

These changes are listed in order of expected benefit for the work involved.

1. Reworking the relay's polling loop would take substantial work. It would
   fix idle CPU use, a latency ripple and the hang when a link drops.
   Tests confirmed the same problem as in 0.3. Removing
   `time.sleep(throttle)` from `worker.run()`
   slows the subprocess deployment by ~13x because the two workers compete
   for the GIL. A simple switch to blocking `recv` lets the workers race during
   in-band negotiation. First put negotiation on one thread, either in a
   dedicated handshake phase or in one `selectors` loop per connection that
   handles both directions.
2. Carrying small messages in the sealed header would take a moderate amount
   of work. A message of up to ~140 bytes fits in one 256-byte covertext.
   For a 64 B interactive message, dropping the separate 92-byte body would
   cut expansion from 5.4x to 4.0x. The CPU cost for one record would match
   `format` mode.
3. Switching the body to AES-GCM would roughly halve body CPU time
   (*estimated*). HMAC-SHA256 runs at ~3 GB/s and AES-CTR at 16 GB/s.
   The body takes under 10% of end-to-end time, too little to justify
   changing the wire format today.
4. Transforming every byte limits `format` mode throughput. The only way
   to speed it up is a faster ranker, such as a C extension that releases
   the GIL.

<a name="resilience--link-dropped-mid-transfer"></a>

## Resilience when a link drops mid-transfer

As in 0.3, when a bidirectional application loses its link, the relay
usually releases it within ~0.5 s. In a minority of runs, a worker blocked
in `sendall` to one peer never checked the other peer. The connection
stayed stuck past the observation window. The 30 s
`runtime.fteproxy.relay.socket_timeout` doesn't help because the poll loop
never blocks on `recv` long enough. Reworking the polling loop as described
above would fix this.

Version 0.4 fixed a separate hang. When a peer closes before negotiation,
the server logs `peer closed before negotiation completed` and releases both
workers.

<a name="what-did-not-turn-out-to-be-a-problem"></a>

## Other measurements

- On slow, high-latency or low-bandwidth links, fteproxy matches raw TCP.
- At cold startup, the server builds ciphers for all 46 formats in ~23 ms.
- Generating the seal pad with `os.urandom` takes ~1 µs of the ~80 µs per header.
- The relay's read size keeps records below the 1 MiB body cap.
- As in 0.3, `network_io`'s `2**18` read size gives the best balance. Larger
  buffers increase latency for small transfers with little gain in bulk throughput.
