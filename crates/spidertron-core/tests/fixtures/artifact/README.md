# Artifact analysis fixtures

Almost every artifact test fixture (PNG, JPEG, GIF, WebP, Exif, ZIP, gzip, tar and KDBX
databases) is built byte by byte inside `src/artifact/tests.rs`, so it needs no file here.

## `synthetic-kdbx4-argon2.kdbx`

An independent KeePass database, written by pykeepass rather than by Spidertron's own test
writer, so the reader is checked against a second implementation. It is synthetic: the
password `fixture-password-not-secret` and every entry are invented for this test.

- KDBX 4.0, AES-256, Argon2d with 1 MiB memory and 2 iterations (lowered from the pykeepass
  default of 64 MiB and 14 iterations so debug-build tests stay fast).
- Group `Servers` holds `Synthetic database` (user `svc-fixture`, password
  `fixture-entry-password`, URL `https://db.example.invalid/`, notes, and a protected custom
  field `API token`); the root group holds `Mail`.

Regenerate it with (pykeepass 4.2.0 from PyPI, run in an empty directory):

```bash
uv run --with pykeepass==4.2.0 python3 -I gen_kdbx.py OUT_DIR
```

## Cross-checking the test writer

`verify_kdbx.py` opens a database with pykeepass and prints its KDF parameters and entries.
The ignored test `write_kdbx_for_cross_check` writes the KDBX 3.1 (AES-KDF, Salsa20 inner
stream), KDBX 4 AES-KDF and KDBX 4 Argon2d/ChaCha20 databases that the unit tests build:

```bash
SPIDERTRON_KDBX_OUT=/tmp/kdbx cargo test -p spidertron-core --lib write_kdbx_for_cross_check -- --ignored
for f in /tmp/kdbx/*.kdbx; do uv run --with pykeepass==4.2.0 python3 -I verify_kdbx.py "$f" "correct horse"; done
```

All three opened in pykeepass 4.2.0 with the expected entries and protected values when this
fixture set was made (2026-12-07).
