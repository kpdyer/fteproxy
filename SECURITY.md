# Security policy

## Supported versions

Only the latest release line (0.4.x) gets security fixes. If you're running
a version earlier than 0.4, please upgrade before reporting an issue.

## Security model

fteproxy 0.4 builds on libfte 0.4. Read
[libfte's security model](https://github.com/kpdyer/libfte/blob/master/SECURITY.md)
first.

Format-Transforming Encryption is designed to get past an on-path observer
that classifies traffic using protocol signatures such as regular expressions
and DPI rules. The shared key protects the confidentiality and integrity of
the tunnelled bytes against that observer. fteproxy is not a general-purpose
VPN. Traffic volume and timing remain visible.

### Shared key

Both endpoints use one 32-byte key for every connection in both directions.
Supply it with `--key` or `--key-file`. Otherwise fteproxy uses the public
constant in `fteproxy/conf.py` and prints a warning at startup. Anyone who
has read the source can read or forge traffic sent with that default key.

Rotate the key before you approach 2^32 records under it.
Every covertext and every hybrid body carries a fresh random 12-byte nonce.
At 2^32 records, the chance of a repeat is about 2^-33. A repeat exposes
only the contents of the two colliding records. It never affects integrity.

### Authentication and ordering

Each formatted covertext is a libfte frame. libfte applies AES-128-CTR
followed by HMAC-SHA256 (Encrypt-then-MAC, 128-bit tag). In `hybrid` mode
the raw record body uses the same construction with subkeys derived from
the shared key.

Each record's position in the stream is sealed inside the covertext.
In `hybrid` mode the body tag also binds that position. Reordering, replaying
or dropping a record within a connection causes authentication to fail and
stops the stream.

### Cross-stream replay

The key is static across connections and directions. A captured record
remains valid at the same position in another stream under the same key.
An active on-path attacker can replay a whole captured stream into a fresh
connection or splice record *i* of stream A into stream B.

Protocols that authenticate their own traffic, such as SSH and TLS, detect
this. Plaintext protocols do not. Fixing this limitation in the 0.4 line
would require a protocol change to negotiate per-connection key material.
Where replay matters, tunnel protocols that authenticate themselves.

### What an observer sees

In `hybrid` mode (the default), only the first `length` bytes of each record
match the target format. The rest is high-entropy ciphertext. The observer
can see its length (the plaintext length plus 28 bytes). In `format` mode,
every byte on the wire matches the target format.

Sealed covertexts are always exactly `length` bytes and use the format's
whole rank space. A short message neither shortens the covertext nor leaves
a run of the format's lowest character.

### Version and mode mismatches

There is no protocol-version handshake. The 0.4 wire format is incompatible
with 0.3.x, and both endpoints must use the same record-layer mode. Either
mismatch causes negotiation to fail. The server logs a warning when the peer
closes, and the client times out. Neither side sends anything in the clear.

### Trusted patterns and lengths

The server compiles only the formats in its own definitions file. A client's
negotiation cell can name one of them but cannot supply a pattern. Never load
a definitions file (`--release`) from an untrusted source. As libfte documents,
a hostile pattern can make DFA construction take exponential time and memory.

### Negotiation cost

For each new connection, the server tries to decrypt the first bytes using
each known request format until one succeeds. It tries the configured
`--upstream-format` first. As in libfte, if the bytes don't match the format,
the attempt fails before the tag check. Scanning all the built-in formats
takes a few milliseconds of CPU time.

## Reporting a vulnerability

Please report vulnerabilities privately. Keep them out of public GitHub
issues, pull requests and discussions.

Open <https://github.com/kpdyer/fteproxy/security/advisories/new> or
go to the repository's [Security tab](https://github.com/kpdyer/fteproxy/security)
and click **Report a vulnerability** to open a private advisory.

Please include as much of this information as you can.

- A description of the vulnerability and its impact
- The affected versions
- Step-by-step instructions to reproduce it or a proof of concept
- Any fix you suggest

### What to expect

We aim to acknowledge new reports within 7 days. We'll keep you informed
as we investigate and prepare a fix. Once a fix is available, we'll coordinate
disclosure and credit you in the advisory unless you prefer to remain anonymous.
