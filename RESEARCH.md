# Research Notes: Reverse-Engineering Ruijie `$10$` Passwords

This document walks through the actual process used to go from
"here's a weird-looking password hash" to "here's a working
decryptor," in case it's useful methodology for similar problems.

## 1. The starting point

Ruijie RGOS configuration files store some passwords like this:

```
username root password 7 $10$27b$28uyR+Uvk3vW$
enable secret 5 $1$22hh$0Btr0B4vywz96wy1
```

Two different formats show up:

- `secret 5` → `$1$<salt>$<hash>` — this is standard **MD5-crypt**,
  the same format used in `/etc/shadow` on Linux systems. One-way,
  not reversible. Out of scope for this repo.
- `password 7` → `$10$<salt>$<hash>$` — despite the `7`, this is
  **not** Cisco's classic reversible XOR "Type 7." It uses a
  different, Ruijie-specific scheme (confusingly, the type number
  embedded *inside* the string is `10`, not `7`).

## 2. First observations from known plaintext/ciphertext pairs

Once a handful of (plaintext, salt, ciphertext) triples were
available — from devices where the password was known — some
patterns emerged immediately:

- **Ciphertext byte-length == plaintext byte-length.** A 9-byte
  password produced a 9-byte (base64-decoded) ciphertext; an
  11-byte password produced 11 bytes. This is the signature of a
  **stream cipher or a block cipher in a streaming mode** (CFB/OFB/CTR),
  not a hash function (which would have fixed output length) and
  not ECB/CBC (which pad to the block size).
- **Same plaintext, different salt → completely different
  ciphertext.** So the salt genuinely participates in the keystream
  generation; it's not just cosmetic.
- Standard candidate algorithms were ruled out one by one by direct
  computation: MD5, SHA-1, SHA-256, PBKDF2 (various iteration
  counts), scrypt, HMAC, and fixed-key RC4 at the obvious offsets
  all failed to reproduce the ciphertext from the plaintext.

A natural hypothesis given the length-preserving property was:

```
ciphertext = plaintext XOR keystream(salt)
```

Extracting `keystream = plaintext XOR ciphertext` for several
samples and testing whether salt could simply be an **index into one
long fixed byte table** (the same idea as Cisco's actual Type 7
`xlat[]` table, just bigger) turned out to be *consistent* —
overlapping keystream segments recovered from different salts never
contradicted each other when placed at `table[salt_int : salt_int+n]`.
That ruled out "it's some hash of the salt" and strongly suggested
"it's a lookup into a static table," but XOR alone never reproduced
a full keystream from any guessed table content, so the next step
was to go get the actual table from the device.

## 3. Pulling the firmware apart

Device: Ruijie NBR6235-E gateway.
Firmware: `NBR_RGOS11.9(6)B17P3_NBR6200-6135-E_13130706_install.bin`
(~97 MB), downloaded from Ruijie's official firmware portal after
creating an account.

```
$ file firmware.bin
firmware.bin: RPM v3.0 bin noarch
```

It's an RPM package. The payload is a gzip-compressed cpio archive:

```
RPM header/signature
  └─ gzip stream (found by magic bytes \x1f\x8b)
       └─ cpio "newc" archive (magic "070701")
            ├─ Config-4.4.52...
            ├─ System.map-4.4.52...
            ├─ kernel.ext3
            ├─ rootfs.ext3        <-- the actual Linux root filesystem
            ├─ u-boot-eg3200.bin
            └─ vmlinux-4.4.52...
```

`rootfs.ext3` is a standard ext3 filesystem image. Since the
sandbox used for this research had no `mount` available, it was
read directly with `debugfs` (from `e2fsprogs`) instead:

```bash
debugfs rootfs.ext3 -R "ls /lib64"
debugfs rootfs.ext3 -R "dump /lib64/libpassword_policy.so.1.0.0 ./libpassword_policy.so.1.0.0"
```

`/lib64/libpassword_policy.so.1.0.0` — the name alone made it the
obvious first place to look. It's a small (45272-byte) AArch64 ELF
shared library.

```bash
$ file libpassword_policy.so.1.0.0
libpassword_policy.so.1.0.0: ELF 64-bit LSB executable, ARM aarch64, ...
```

## 4. Finding the relevant function

```bash
$ readelf -s libpassword_policy.so.1.0.0 | grep login
    47: 0000000000006570   856 FUNC    GLOBAL DEFAULT  11 login_password_encrypt
    ..: 00000000000061c8   932 FUNC    GLOBAL DEFAULT  11 login_password_encrypt_for_ipsec
    ..: 0000000000006fc0   412 FUNC    GLOBAL DEFAULT  11 login_password_decrypt
    ..: 0000000000006930   316 FUNC    GLOBAL DEFAULT  11 login_chk_isvalid_aes_pwd
```

Note there's a decoy here: `login_password_encrypt_for_ipsec` is a
*different* function (used for IPsec PSK encryption, a separate but
similarly-structured scheme with its own PBKDF2 call). The function
that actually implements `password 7` / `$10$` is plain
`login_password_encrypt`.

`strings` on the binary surfaced some very suspicious data:

```
*@##Wxf^cOurGer*mArKLe%aIRwolf&^StarRdH#&)####^*$%!!#&)%071177
aScLdjs8h23u42ASFDea34sndyA3dKn12dKfCyY2kaQ... (512 bytes)
gZf48SCsXQ>hCV)$CEA=ZSS@jFCDGrct0*YS3[T3c}... (1088 bytes)
efCnnuPSF%+sp9KLQ5&$@dZT={Dr*YLdrHQi!{aKI7... (1088 bytes)
```

The first two (a 62-byte "key-looking" string and a 512-byte "salt-
looking" string) turned out to belong to the IPsec-PSK PBKDF2 path
(a red herring for this particular problem — relevant to
`login_password_encrypt_for_ipsec`, not `login_password_encrypt`).
The two 1088-byte strings were the actual payoff.

## 5. Decompiling instead of hand-disassembling

Manually decoding raw AArch64 opcodes byte-by-byte (which is where
this research started, with no disassembler on hand) works but is
extremely slow and error-prone — `ADRP`/`ADD` pairs for loading data
addresses are especially easy to misdecode by hand. The breakthrough
came from uploading the 45KB `.so` file to
[**dogbolt.org**](https://dogbolt.org) (Decompiler Explorer), an
online aggregator that runs a binary through multiple decompilers
(Ghidra, Hex-Rays, Binary Ninja, angr, etc.) and shows the output
side by side for free, with no setup required.

Hex-Rays' output for `login_password_encrypt` was immediately
legible C, e.g. (abbreviated):

```c
__int64 __fastcall login_password_encrypt(const char *a1, char *a2, const char *a3, size_t a4)
{
  ...
  // a3 is the salt string, parsed into an integer v18, masked to &0x3FF
  v19 = &aGzf48scsxqHcvC[(int)v18];          // table #1, sliced at offset
  v20 = *(_QWORD *)&aEfcnnupsfSp9kl[(int)v18];     // table #2, sliced at offset
  v21 = *(_QWORD *)&aEfcnnupsfSp9kl[(int)v18 + 8];
  ...
  v45[0] = v20; v45[1] = v21;   // 16 bytes from table #2
  v43[0] = v22; v43[1] = v23;   // 16 bytes from table #1
  memset(s, 0, sizeof(s));
  v24 = sub_5810((__int64)a1, v10, (__int64)v43, v45, (__int64)s);
  ...
  // base64-encode s via BIO_f_base64 / BIO_new / BIO_write
  // then snprintf(a2, a4, "%c%s%c%03x%c", '$', "10", '$', v18, '$')
  ...
}
```

So `sub_5810` is called with the password, its length, 16 bytes
sliced from table #1 (`aGzf48scsxqHcvC`, i.e. the string starting
with `gZf48SCsXQ...`), and 16 bytes from table #2
(`aEfcnnupsfSp9kl`, starting with `efCnnuPSF...`). The rest of the
function is just base64-encoding the result and formatting the
`$10$<salt>$<hash>$` string.

Decompiling `sub_5810` resolved exactly what those two inputs mean:

```c
__int64 __fastcall sub_5810(__int64 a1, unsigned int a2, __int64 a3, __int64 *a4, __int64 a5)
{
  ...
  memset(s, 0, 0xF4u);
  if ( (AES_set_encrypt_key(a3, 128, s) & 0x80000000) != 0 )   // a3 = table #1 slice -> AES KEY
    return 0xFFFFFFFFLL;
  v13 = *a4;          // a4 = table #2 slice -> AES IV
  v14 = a4[1];
  v17[0] = v13;
  v17[1] = v14;
  AES_cfb128_encrypt(a1, a5, (int)a2, s, v17, &v16, 1);   // encrypt=1
  return a2;
}
```

This nailed down the algorithm completely:

- **Table #1 slice → AES-128 key** (via `AES_set_encrypt_key`)
- **Table #2 slice → AES CFB IV**
- **`AES_cfb128_encrypt`** does the actual work, operating on the
  raw password bytes in CFB (stream) mode — which also explains the
  ciphertext-length-equals-plaintext-length property observed back
  in step 2.

## 6. Verification

With the two tables extracted verbatim from the `.so` file and the
algorithm above implemented in Python (first via shelling out to
`openssl enc -aes-128-cfb`, later reimplemented with
`pycryptodome` for portability), every previously-collected
plaintext/ciphertext pair decrypted correctly on the first try:

```
salt=27b: Ruijie123    ✅
salt=338: Ruijie123    ✅
salt=307: passWord!@#  ✅
salt=18a: Aaaa111!     ✅
salt=08f: Aaaa112!     ✅
salt=39c: Aaaa111!     ✅
salt=013: Aaaa111!     ✅
salt=37f: Bbbb222!     ✅
salt=314: Aaaa113!     ✅
```

(Two of these initially appeared to "fail" — but that turned out to
be a bookkeeping mistake on the researcher's side, where a plaintext
had been paired with the wrong ciphertext sample. The algorithm
decrypted them correctly; the recorded "expected" plaintext for
those two rows was simply wrong.)

## 7. Lessons / takeaways

- **Length-preservation is the single strongest signal that
  something is encryption, not hashing.** It's worth checking before
  trying to crack anything as if it were a slow KDF.
- **"Type N" labels in vendor configs are not reliable indicators of
  the underlying algorithm.** Ruijie's `password 7` is nothing like
  Cisco's Type 7, and the string format (`$10$...`) is a better
  signal of the real scheme than the CLI keyword.
- **When static analysis by hand stalls, a free online decompiler
  aggregator (dogbolt.org) can save hours.** A 45KB shared library
  is well within what these services can chew through in seconds,
  and Hex-Rays' output in particular tends to be very close to
  readable C, including meaningful names for most non-static (PLT)
  calls like `AES_set_encrypt_key`.
- **Hardcoding key material in firmware that ships to every unit
  provides essentially zero cryptographic protection** once any one
  copy of the firmware is in researchers' hands — which, for
  consumer/SMB network gear, is basically guaranteed over a long
  enough timeline.
