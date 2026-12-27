# FTE output format examples

These three scripts call libfte directly to show how the same data looks in
different covertext formats. They don't use sockets or a proxy.

| Script | What it shows |
|--------|---------------|
| `comparison_demo.py` | One message in nine formats side by side (lowercase, uppercase, digits, hex, words, binary, base64, URL path, CSV) |
| `words_demo.py` | Messages as space-separated lowercase words |
| `http_demo.py` | Messages as `GET /... HTTP/1.1` requests |

```bash
python3 comparison_demo.py
python3 words_demo.py
python3 http_demo.py
```

Each script builds a cipher with `fte.FTE(output_format=fte.RegexFormat(pattern, length=N), key=key)`,
encrypts a message, checks that it decrypts, and prints the covertext.

## Reading the output

Each raw libfte covertext is exactly `length` bytes. A short message leaves
unused space at the start. The scripts print this as a run of the format's
lowest-ranked character. For letters you'll see `aaaa...`, for digits
`0000...`, for words `a a a`, and for HTTP
`GET /000...0<random tail> HTTP/1.1`.

fteproxy's record layer fills the unused space with random padding before
encryption. The whole covertext then looks like random text in the chosen
format (`GET /0ECRjVCS...`).

To avoid the run in a script, choose a `length` close to what the message
needs (as in libfte's README), or pad the plaintext to
`cipher.max_plaintext_bytes` yourself.

## Using a format with the proxy

Every built-in format has a `-request` (client to server) and a `-response`
(server to client) definition in `fteproxy/defs/20260110.json`. Pick them on
the client. The server negotiates the matching pair automatically.

```bash
python3 -m fteproxy --mode client --upstream-format words-request --downstream-format words-response ...
```

By default (`--record-layer-mode hybrid`) only a fixed-length header per record
is in the chosen format and the rest of the record is raw ciphertext. Add
`--record-layer-mode format` on both endpoints to put every byte in the format,
at much lower throughput. See the main README's "Upgrading to 0.4.0" section.

## Why different formats?

Use HTTP-like formats (`http-simple`, `manual-http`) for web traffic and
words or sentences for natural text. Hex and base64 look like encoded data
common in APIs. Digits, IP addresses and timestamps look like numeric fields.

The full list is in [`../README.md`](../README.md#available-formats).
