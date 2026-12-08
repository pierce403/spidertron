"""Open a KDBX file with pykeepass and print its KDF and entries (cross-check helper)."""
import sys
from pykeepass import PyKeePass

kp = PyKeePass(sys.argv[1], password=sys.argv[2])
print("version", kp.version)
try:
    kdf = kp.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    print("kdf", {k: (v.value if not isinstance(v.value, (bytes, bytearray)) else len(v.value)) for k, v in kdf.items()})
except Exception as exc:  # KDBX 3 has no KDF dictionary
    print("kdf n/a", type(exc).__name__)
for e in kp.entries:
    print("entry", e.group.name, "|", e.title, "|", e.username, "|", e.password, "|", e.notes, "|", e.custom_properties)
