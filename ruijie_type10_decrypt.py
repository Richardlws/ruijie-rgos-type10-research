#!/usr/bin/env python3
"""
Ruijie (锐捷) RGOS "$10$" password decryptor
=============================================

Decrypts the "$10$<salt>$<base64>$" password format used in Ruijie
RGOS device configuration files (shown as `password 7` in running-config).

Despite reusing Cisco's "type 7" label, this is NOT the classic
Cisco Type 7 XOR obfuscation. It is AES-128-CFB encryption with a
Key and IV derived from two fixed 1088-byte tables hardcoded inside
`libpassword_policy.so` on the device, indexed by the salt value.

Algorithm
---------
    offset = int(salt, 16) & 0x3FF
    key    = TABLE_KEY[offset : offset + 16]
    iv     = TABLE_IV [offset : offset + 16]
    plaintext = AES_128_CFB_decrypt(base64_decode(hash), key, iv)

Both TABLE_KEY and TABLE_IV were extracted from the firmware image
`NBR_RGOS11.9(6)B17P3_NBR6200-6135-E_13130706_install.bin`
(shared library: /lib64/libpassword_policy.so.1.0.0, function
`login_password_encrypt` / `sub_5810`).

Because the key material is a static constant baked into every
device's firmware, this encryption provides essentially no security:
anyone with the firmware (or this script) can decrypt any `$10$`
password instantly, with no brute-forcing required.

Usage
-----
    python3 ruijie_type10_decrypt.py '$10$27b$28uyR+Uvk3vW$'
    # -> Ruijie123

Dependencies: pycryptodome (`pip install pycryptodome`)
"""
import sys
import base64
from Crypto.Cipher import AES

# Extracted from libpassword_policy.so.1.0.0 @ offset 0x9990 (1088 bytes)
# Used as the AES-128 key source.
TABLE_KEY = (
    b"gZf48SCsXQ>hCV)$CEA=ZSS@jFCDGrct0*YS3[T3c}#Su][>(2O*UHGuA>QB2j]>Xd9e+U1z4h}de"
    b"$GM+U8KTkK}W=xA}i|+U%o|3+WC20Y651M7|mP2]8v02MU0dp<=q~~f&5gNB>a[*W%f4PdMr[!<6!"
    b"v%(=g5f@7VvZ3dbSUEdgiW3w<o55U}djsq#8NxpFChJ}]C(Bet6K>2cv6]cCEBy!|9{9)}z0mXj&f}"
    b"cH3TVVC%~mar6o)s<OujUQkm6gz%B&JL8DiF2[<m&KqY|NSGV)+9HlV]r0hAdhwc[aX$TdH}#j)qw"
    b"ELorHJ6<h5t4EDi!e8X3oVHPx85cU{WGttX@$9Fmqwb&=]yGIuc&Y+zG($AUIDi|E0*0!2dg#}on{"
    b"FG9+dD>S$j7SfCJT<R~1hI+DctRohxLxmC|)8Q1g>n7vCoLF=DoP<O#dQ&VT(]knN#Ux76#iSk!<~"
    b"D6h@y5Jw&bAAilsH|5(JKrn{xeT6{XNq~!y{>pI47RwtBX57sj|f[XFh>TayMXbbOrPC4gdq>TR%K"
    b"Wtt4gDdzi{+q(tdKQVXk<Nm{}OCCQsky]}q|Td0H$TB~rP*zh{Eh5yFRW=$qP1|JUkiMXo>(mvoP|]"
    b"fT8mg2ZTxxdPdI4=+ySQ6seiZqdj@WhOYEDbQ]3zgu~Ot]3D4(%Cnx*=Pwt6DqTOr02yA$Q2+6U<vj"
    b"wJhh~NQgz5|XVN+M2@{2BdoifCAh>|F=o$Z=800ix@i3o@t]jr%XbP14y}mC3[gz{c<OGYAP4eQ$~"
    b"Bi(k3v~+csLIg#kZ3UJ5u&Z)ZLr!6=BQD%vMw8DY}rr%(UtR[r)7Cpb6bTn9rC+V)SZgBu]NS=JHh"
    b"6R*ARgK@S{O}{YEbQ[0VrQu<tT[0o5+STH~NEPC#g&BN6<KXa[lCkSEN@MwNA2T@4is2>&E|{N[Yx"
    b"SH89]ce$4!l@M[&1mkRz=tI~+MVFAHRn%=C*40SaIynbV76(uEGi76LR95bKvqrp(]xa8#hxZ=sXWV"
    b"g}g=ntQWt0|&E3h9#e67&tt>zxT%(#58st0<jL2hMzoNgpZzm)$y2B}S<jj2RhdKzvXHbiHn*Mw2]U"
    b"!mk~%"
)

# Extracted from libpassword_policy.so.1.0.0 @ offset 0x9dd8 (1088 bytes)
# Used as the AES-128 IV source.
TABLE_IV = (
    b"efCnnuPSF%+sp9KLQ5&$@dZT={Dr*YLdrHQi!{aKI7l|ME4>6T4d4rJxZq>=Me<HvCCt5CqZi!RVGC"
    b"Biu)0q(oPvCzd(LI&ib9]4r(}}[WX}u>56}VxdpIrDK1hKrvrWMO{OUk8#<G3wOq(!c&ZfV(DXKnVo"
    b"4Ia(kOIq<RoyILf#FD(M2XrBGLIy<<|L}w2iZiPVBuiH|Pd>>GOhw[FMZ>|KRjZ!&bfsgcuo@U9Rh5"
    b"lyp0%82jc(k=9s@Ze9y]}Xbd*C@I#*S7oL5y+hlg1R5k{Yti>VnKp*+q]QFiu2Xdq)Voh>>Qy||w[g"
    b"ZT%MZyNzX!WJhJPb%4DCTqrVx)U)qyh@KmKwLIc0iR7lQU#LUg7}emjL{Zy{VO{q)E~{O~{2M!t7Jh"
    b"9Qc>OyZo[bkhID3|gENM&{3<v6Xso<R&2flMGMM{w=(TEcrK>Q[yYxUv5ddr=XVGU}v1mPtff73CXOU"
    b"13F$$EhHIj5I+emJY5+w2u9KK=)FVNbJ7PxFm<{bke6@78F~Wh!o[(p3Lx7qTw@U*0PvN}{5cwtT{cl"
    b"6Hk7GUD0WWc>]qj0IwP{yUK7o*za|T|ETrm9jyYNo6BHpNS*(%Y1%Q&cUB3vWy6N&bk4J>w6)d&u=1a"
    b"WqOkjCsAJ9wa5QRM<gQUMBHcb[+~fgxa]E&E5!e7%c&A[}7wa03cthX#Mw6C91YjvEBdJvylUJ%x<>z"
    b"xEg5K6E+7s}FSP6![26md[C3{&]xk6zskJLlxY0jc{b1&}rWGO0s)dPY6H0MBn(c&<nGCc+9qinJy!t"
    b"H}Rv8EpK*lJ1mddhax[=gG%&BM6Nf[EKimfU|gJ|3Yp<T!u+ma0NLd*RNe995sDfKWh%wI554X3R>Le"
    b"dNmdQ<Yb8]hE@u9AN*2+c>T+~IQNPsWVs&0NtpjJ=Ie@lTTX{*WT=lm9@s7T1V$LR6#cM5sF)uIUQD"
    b"<MABsE<qOjO{AoA3In}de~+ky$gyL&{cqJ@)R]Fd28BSmJL6bD}rceqgu83)JntFb*}*MKs9+xZ8+Dh"
    b"d8dxn[UWx+XXc(Or5WNgktwQ]K8}{E5)R#&)u7zpx2}M%bnrdRyG]|~)3j7KB0]N@ng"
)


def decrypt(ciphertext_full: str) -> str | None:
    """
    Decrypt a Ruijie `$10$<salt>$<base64>$` password string.

    Returns the plaintext password, or None if the input doesn't
    look like a valid `$10$` string.
    """
    parts = ciphertext_full.strip().split("$")
    # "$10$salt$hash$..." -> ['', '10', 'salt', 'hash', ...]
    if len(parts) < 4 or parts[1] != "10":
        return None

    salt_str = parts[2]
    hash_b64 = parts[3]

    offset = int(salt_str, 16) & 0x3FF
    pad = (4 - len(hash_b64) % 4) % 4
    ciphertext = base64.b64decode(hash_b64 + "=" * pad)

    key = TABLE_KEY[offset: offset + 16]
    iv = TABLE_IV[offset: offset + 16]

    cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
    plaintext = cipher.decrypt(ciphertext)
    return plaintext.decode(errors="replace")


def encrypt(password: str, salt_str: str) -> str:
    """
    Encrypt `password` using an explicit 3-hex-digit salt, producing
    a `$10$<salt>$<base64>$` string identical to what the device emits.
    """
    offset = int(salt_str, 16) & 0x3FF
    key = TABLE_KEY[offset: offset + 16]
    iv = TABLE_IV[offset: offset + 16]

    cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
    ciphertext = cipher.encrypt(password.encode())
    hash_b64 = base64.b64encode(ciphertext).decode()
    return f"$10${salt_str}${hash_b64}$"


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} '$10$<salt>$<hash>$'")
        print(f"Example: python3 {sys.argv[0]} '$10$27b$28uyR+Uvk3vW$'")
        sys.exit(1)

    result = decrypt(sys.argv[1])
    if result is not None:
        print(result)
    else:
        print("error: input does not look like a $10$ password string", file=sys.stderr)
        sys.exit(2)
