# Programmatic fteproxy examples

Use fteproxy's Python API directly in your applications.

## Examples

### 1. `simple_encoder.py`

Encode and decode data with FTE without opening a socket.

### 2. `echo_client.py` / `echo_server.py`

Exchange messages with an echo server using `fteproxy.wrap_socket()`.

### 3. `format_demo.py`

Compare output formats including words, hex and base64.

### 4. `custom_format.py`

Define and use custom regex formats.

### 5. `file_transfer.py`

Transfer a file using FTE encoding.

## Running the examples

```bash
# Install fteproxy first
pip install fteproxy

# Run simple encoder demo
python simple_encoder.py

# Run echo server/client (in separate terminals)
python echo_server.py
python echo_client.py

# See different output formats
python format_demo.py

# Create custom formats
python custom_format.py
```
