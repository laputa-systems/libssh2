import base64
from pathlib import Path
import struct
import sys

seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
der = bytes.fromhex("302e020100300506032b657004220420") + seed
pem = base64.b64encode(der).decode("ascii")
Path(sys.argv[1]).write_text("-----BEGIN PRIVATE KEY-----\n" + pem + "\n-----END PRIVATE KEY-----\n")
name = b"ssh-ed25519"
wire = struct.pack(">I", len(name)) + name + struct.pack(">I", len(public)) + public
print("ssh-ed25519 " + base64.b64encode(wire).decode("ascii"))
