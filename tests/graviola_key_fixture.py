import base64
from pathlib import Path
import struct
import sys

lines = Path(sys.argv[1]).read_bytes().splitlines()
if lines[0] != b"-----BEGIN OPENSSH PRIVATE KEY-----" or lines[-1] != b"-----END OPENSSH PRIVATE KEY-----":
    raise SystemExit("unexpected OpenSSH private key envelope")
data = base64.b64decode(b"".join(lines[1:-1]), validate=True)
magic = b"openssh-key-v1\0"
if not data.startswith(magic):
    raise SystemExit("unexpected OpenSSH private key magic")
pos = len(magic)


def read_string():
    global pos
    length = struct.unpack_from(">I", data, pos)[0]
    pos += 4
    value = data[pos:pos + length]
    if len(value) != length:
        raise SystemExit("truncated OpenSSH fixture")
    pos += length
    return value


cipher, kdf, options = read_string(), read_string(), read_string()
if (cipher, kdf) != (b"aes256-ctr", b"bcrypt") or len(options) < 8:
    raise SystemExit("fixture does not use bcrypt and AES-256-CTR")
salt_len = struct.unpack_from(">I", options, 0)[0]
if len(options) != 4 + salt_len + 4 or salt_len == 0:
    raise SystemExit("invalid bcrypt options")
rounds = struct.unpack_from(">I", options, 4 + salt_len)[0]
if rounds != 16:
    raise SystemExit("unexpected bcrypt work factor")
print("OpenSSH fixture: bcrypt (16 rounds), AES-256-CTR")
