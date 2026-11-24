# Ruijie (锐捷) RGOS `$10$` Password Decryption

A full reverse-engineering writeup and working decryptor for the
`$10$<salt>$<hash>$` password format found in Ruijie (锐捷) RGOS
device configuration files — shown in `running-config` as
`password 7`.

[中文说明见此](README.zh-CN.md)

> **TL;DR:** It's not a hash. It's AES-128-CFB with a **static, hardcoded
> key/IV table** baked into every device's firmware. Any password
> using this format can be instantly decrypted — no brute force, no
> wordlist, no GPU required.

## Example

```bash
$ python3 ruijie_type10_decrypt.py '$10$27b$28uyR+Uvk3vW$'
Ruijie123
```

```
username root password 7 $10$27b$28uyR+Uvk3vW$
                          ^^^^^^^^^^^^^^^^^^^^^
                          this decrypts to "Ruijie123"
```

## Background

Ruijie reuses Cisco's `password 7` label for this field, which has
led to some confusion — **this is not** the classic Cisco "Type 7"
XOR-with-fixed-table obfuscation. The actual format stored is
`$10$<salt>$<base64>$`, and despite superficially looking like a
crypt(3)-style salted hash (e.g. `$1$...$` MD5-crypt), it is fully
**reversible symmetric encryption**, not a one-way hash.

This repo documents the full process of figuring that out — from
collecting known plaintext/ciphertext pairs, to pulling apart the
device firmware, to decompiling the responsible shared library and
confirming the algorithm bit-for-bit.

## The Algorithm

```
format:  $10$<salt>$<base64(ciphertext)>$

offset = int(salt, 16) & 0x3FF        # salt -> integer, clamped to 0..1023
key    = TABLE_KEY[offset : offset+16]  # AES-128 key
iv     = TABLE_IV [offset : offset+16]  # AES-128 CFB IV
ciphertext = AES-128-CFB-encrypt(password, key, iv)
output = base64(ciphertext)
```

- `salt` is a random 3-hex-digit string, stored in the clear.
- `TABLE_KEY` and `TABLE_IV` are two **fixed 1088-byte ASCII strings**,
  hardcoded in the firmware (see below). The salt is just an index
  into these tables — there is no secret involved beyond "possession
  of the firmware."
- Ciphertext length always equals plaintext length (a hallmark of
  stream-mode block cipher encryption, CFB in this case), which was
  the first big clue this wasn't a hash.

Both tables are embedded directly in [`ruijie_type10_decrypt.py`](ruijie_type10_decrypt.py)
and in the standalone [`ruijie_decrypt.py`](ruijie_decrypt.py) (openssl-CLI version).

### Where the key material comes from

Extracted via firmware teardown of a Ruijie **NBR6235-E** gateway,
firmware `NBR_RGOS11.9(6)B17P3_NBR6200-6135-E_13130706_install.bin`:

```
RPM package
  └─ gzip-compressed cpio archive
       └─ rootfs.ext3
            └─ /lib64/libpassword_policy.so.1.0.0   (AArch64 ELF, 45272 bytes)
                 ├─ login_password_encrypt()   @ 0x6570
                 ├─ login_password_decrypt()   @ 0x6fc0
                 └─ sub_5810()                 (AES_set_encrypt_key + AES_cfb128_encrypt)
```

Decompiling `login_password_encrypt` (via [Hex-Rays](https://hex-rays.com/)
through [dogbolt.org](https://dogbolt.org)) shows the two fixed tables
being sliced at `salt & 0x3FF` and fed into `sub_5810`, which turned
out to just be a thin wrapper around OpenSSL's `AES_set_encrypt_key`
+ `AES_cfb128_encrypt`:

```c
// login_password_encrypt (simplified)
v19 = &TABLE_KEY[offset];
v20 = TABLE_IV[offset];
sub_5810(password, len, /* key */ v19, /* iv */ v20, output);

// sub_5810
AES_set_encrypt_key(key, 128, aes_ks);
AES_cfb128_encrypt(input, output, len, aes_ks, iv, &num, AES_ENCRYPT);
```

## Files

| File | Description |
|---|---|
| [`ruijie_type10_decrypt.py`](ruijie_type10_decrypt.py) | Pure-Python decryptor/encryptor using `pycryptodome`. No external tools needed. |
| [`ruijie_decrypt.py`](ruijie_decrypt.py) | Decrypt-only version that shells out to the `openssl` CLI instead of a Python crypto library. |
| [`RESEARCH.md`](RESEARCH.md) | Full writeup: how the plaintext/ciphertext pairs were collected, how the firmware was pulled apart, and how the algorithm was confirmed. |

## Usage

```bash
pip install pycryptodome
python3 ruijie_type10_decrypt.py '$10$27b$28uyR+Uvk3vW$'
# Ruijie123
```

Or, with no Python dependency beyond the standard library (requires
the `openssl` CLI on your `$PATH`):

```bash
python3 ruijie_decrypt.py '$10$27b$28uyR+Uvk3vW$'
```

You can also encrypt (useful for test vectors / sanity-checking):

```python
from ruijie_type10_decrypt import encrypt
encrypt("Ruijie123", "27b")
# '$10$27b$28uyR+Uvk3vW$'
```

## Verified test vectors

| Plaintext | Salt | Ciphertext (hash part) |
|---|---|---|
| `Ruijie123` | `27b` | `28uyR+Uvk3vW` |
| `Ruijie123` | `338` | `TaBr1fVCUYOC` |
| `passWord!@#` | `307` | `+xdlFJqSgSwS3Ys=` |
| `Aaaa111!` | `18a` | `JtGqrrL3E7g=` |
| `Aaaa111!` | `39c` | `f4CdEnB5hI8=` |
| `Aaaa111!` | `013` | `Y8D33iwzW2c=` |
| `Aaaa112!` | `08f` | `hNT7VNQX3Dw=` |
| `Aaaa113!` | `314` | `z8hYf0uX1IU=` |
| `Bbbb222!` | `37f` | `bY4QaLU628g=` |
| `jswb@123` | `24d` | `n71Vrr87KQY=` |

## Security Implications

| | |
|---|---|
| Algorithm | AES-128-CFB |
| Reversibility | **Fully reversible** — no brute force needed |
| Key secrecy | **None** — the key/IV tables are static constants shipped in every device's firmware |
| What it actually protects against | Only "glancing at `show running-config`" — nothing more |
| Risk | Anyone with (a) this repo, or (b) the firmware, can recover any `$10$`-formatted password instantly |

This is **not** a secure password storage format. If you maintain
Ruijie devices, treat anything stored as `password 7` / `$10$...$`
as plaintext for threat-modeling purposes. A one-way KDF (scrypt,
PBKDF2, bcrypt — Ruijie's own Type 9 uses scrypt) would not have
this property.

## Scope / what this does *not* cover

- This repo is about the **`$10$`** format only. Ruijie devices also
  support `secret 5` (standard Unix MD5-crypt, `$1$salt$hash`), which
  **is** a genuine one-way hash and is *not* broken by anything here.
- Firmware and library versions may differ across Ruijie product
  lines and RGOS releases. The tables in this repo were extracted
  from one specific firmware build (`NBR_RGOS11.9(6)B17P3`) running
  on an NBR6235-E; other builds may use different tables, though the
  overall algorithm is expected to be the same given how the format
  is version-tagged (`$10$`).

## Related work — and why this is a different bug

A search turned up one existing public tool for Ruijie password
recovery:
[`zzxzhuo/Ruijie-Type7-Password-Decrypt`](https://github.com/zzxzhuo/Ruijie-Type7-Password-Decrypt).
That project targets a genuinely different, older scheme: a
**Vigenère/XOR cipher against a single fixed constant string**,
in the same spirit as Cisco's actual "Type 7." It's a good read, but
it does not apply to the format documented here.

The two schemes are easy to tell apart once you know what to look
for:

| | Cisco-style Type 7 (`zzxzhuo`'s target) | This repo (`$10$...$`) |
|---|---|---|
| Stored as | `password 7 <hex digits>` | `password 7 $10$<salt>$<base64>$` |
| Salt | 2-digit decimal index into one 25-char constant | 3-hex-digit value, indexes a 1024-byte window of two 1088-byte tables |
| Cipher | Repeating-key XOR (Vigenère) | AES-128 in CFB mode |
| Output encoding | Raw hex | Base64 |
| Key material size | One ~25-byte string | Two 1088-byte tables (key source + IV source) |

No public writeup or tool for the `$10$`/AES-CFB scheme turned up in
research prior to this repo (as of the time this was written) — the
rest of what's publicly indexed about Ruijie's `password 7` either
describes the Cisco-style XOR variant, is vendor command-reference
documentation that only says the password "is encrypted" without
detailing how, or is unrelated (e.g. portal/SAM authentication
bugs). If you find prior art that does cover this specific format,
please open an issue — attribution welcome.

## Disclaimer

Published for security research, auditing, and legitimate password
recovery purposes (e.g., recovering your own forgotten device
passwords, or demonstrating this as a finding to the vendor). Don't
use this against systems you don't own or have authorization to
test.
