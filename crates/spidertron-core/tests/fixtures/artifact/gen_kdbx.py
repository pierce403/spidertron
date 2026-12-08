"""Generate the synthetic KeePass fixture used by spidertron-core's artifact tests.

Usage: uv run --with pykeepass==4.2.0 python3 -I gen_kdbx.py OUT_DIR
"""
import sys
from pykeepass import create_database

PASSWORD = "fixture-password-not-secret"
out_dir = sys.argv[1]
path = f"{out_dir}/synthetic-kdbx4-argon2.kdbx"
kp = create_database(path, password=PASSWORD)
kdf = kp.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
# Keep the test fast: 1 MiB, 2 iterations (the pykeepass default is 64 MiB, 14 iterations).
kdf["M"].value = 1024 * 1024
kdf["I"].value = 2
servers = kp.add_group(kp.root_group, "Servers")
e = kp.add_entry(servers, "Synthetic database", "svc-fixture", "fixture-entry-password",
                 url="https://db.example.invalid/", notes="synthetic notes line")
e.set_custom_property("API token", "fixture-token-value", protect=True)
kp.add_entry(kp.root_group, "Mail", "someone@example.invalid", "second-fixture-password")
kp.save()
print("saved", path)
