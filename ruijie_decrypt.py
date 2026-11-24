#!/usr/bin/env python3
"""
锐捷设备 Type 10 密码解密工具
密文格式: $10$<salt>$<base64>$
算法: AES-128-CFB
  offset = int(salt, 16) & 0x3FF
  Key = S1[offset:offset+16]  (来自 libpassword_policy.so.1.0.0)
  IV  = S2[offset:offset+16]
"""
import sys, base64, subprocess

# 硬编码于 libpassword_policy.so.1.0.0
S1 = b"gZf48SCsXQ>hCV)$CEA=ZSS@jFCDGrct0*YS3[T3c}#Su][>(2O*UHGuA>QB2j]>Xd9e+U1z4h}de$GM+U8KTkK}W=xA}i|+U%o|3+WC20Y651M7|mP2]8v02MU0dp<=q~~f&5gNB>a[*W%f4PdMr[!<6!v%(=g5f@7VvZ3dbSUEdgiW3w<o55U}djsq#8NxpFChJ}]C(Bet6K>2cv6]cCEBy!|9{9)}z0mXj&f}cH3TVVC%~mar6o)s<OujUQkm6gz%B&JL8DiF2[<m&KqY|NSGV)+9HlV]r0hAdhwc[aX$TdH}#j)qwELorHJ6<h5t4EDi!e8X3oVHPx85cU{WGttX@$9Fmqwb&=]yGIuc&Y+zG($AUIDi|E0*0!2dg#}on{FG9+dD>S$j7SfCJT<R~1hI+DctRohxLxmC|)8Q1g>n7vCoLF=DoP<O#dQ&VT(]knN#Ux76#iSk!<~D6h@y5Jw&bAAilsH|5(JKrn{xeT6{XNq~!y{>pI47RwtBX57sj|f[XFh>TayMXbbOrPC4gdq>TR%KWtt4gDdzi{+q(tdKQVXk<Nm{}OCCQsky]}q|Td0H$TB~rP*zh{Eh5yFRW=$qP1|JUkiMXo>(mvoP|]fT8mg2ZTxxdPdI4=+ySQ6seiZqdj@WhOYEDbQ]3zgu~Ot]3D4(%Cnx*=Pwt6DqTOr02yA$Q2+6U<vjwJhh~NQgz5|XVN+M2@{2BdoifCAh>|F=o$Z=800ix@i3o@t]jr%XbP14y}mC3[gz{c<OGYAP4eQ$~Bi(k3v~+csLIg#kZ3UJ5u&Z)ZLr!6=BQD%vMw8DY}rr%(UtR[r)7Cpb6bTn9rC+V)SZgBu]NS=JHh6R*ARgK@S{O}{YEbQ[0VrQu<tT[0o5+STH~NEPC#g&BN6<KXa[lCkSEN@MwNA2T@4is2>&E|{N[YxSH89]ce$4!l@M[&1mkRz=tI~+MVFAHRn%=C*40SaIynbV76(uEGi76LR95bKvqrp(]xa8#hxZ=sXWVg}g=ntQWt0|&E3h9#e67&tt>zxT%(#58st0<jL2hMzoNgpZzm)$y2B}S<jj2RhdKzvXHbiHn*Mw2]U!mk~%"
S2 = b"efCnnuPSF%+sp9KLQ5&$@dZT={Dr*YLdrHQi!{aKI7l|ME4>6T4d4rJxZq>=Me<HvCCt5CqZi!RVGCBiu)0q(oPvCzd(LI&ib9]4r(}}[WX}u>56}VxdpIrDK1hKrvrWMO{OUk8#<G3wOq(!c&ZfV(DXKnVo4Ia(kOIq<RoyILf#FD(M2XrBGLIy<<|L}w2iZiPVBuiH|Pd>>GOhw[FMZ>|KRjZ!&bfsgcuo@U9Rh5lyp0%82jc(k=9s@Ze9y]}Xbd*C@I#*S7oL5y+hlg1R5k{Yti>VnKp*+q]QFiu2Xdq)Voh>>Qy||w[gZT%MZyNzX!WJhJPb%4DCTqrVx)U)qyh@KmKwLIc0iR7lQU#LUg7}emjL{Zy{VO{q)E~{O~{2M!t7Jh9Qc>OyZo[bkhID3|gENM&{3<v6Xso<R&2flMGMM{w=(TEcrK>Q[yYxUv5ddr=XVGU}v1mPtff73CXOU13F$$EhHIj5I+emJY5+w2u9KK=)FVNbJ7PxFm<{bke6@78F~Wh!o[(p3Lx7qTw@U*0PvN}{5cwtT{cl6Hk7GUD0WWc>]qj0IwP{yUK7o*za|T|ETrm9jyYNo6BHpNS*(%Y1%Q&cUB3vWy6N&bk4J>w6)d&u=1aWqOkjCsAJ9wa5QRM<gQUMBHcb[+~fgxa]E&E5!e7%c&A[}7wa03cthX#Mw6C91YjvEBdJvylUJ%x<>zxEg5K6E+7s}FSP6![26md[C3{&]xk6zskJLlxY0jc{b1&}rWGO0s)dPY6H0MBn(c&<nGCc+9qinJy!tH}Rv8EpK*lJ1mddhax[=gG%&BM6Nf[EKimfU|gJ|3Yp<T!u+ma0NLd*RNe995sDfKWh%wI554X3R>LedNmdQ<Yb8]hE@u9AN*2+c>T+~IQNPsWVs&0NtpjJ=Ie@lTTX{*WT=lm9@s7T1V$LR6#cM5sF)uIUQD<MABsE<qOjO{AoA3In}de~+ky$gyL&{cqJ@)R]Fd28BSmJL6bD}rceqgu83)JntFb*}*MKs9+xZ8+Dhd8dxn[UWx+XXc(Or5WNgktwQ]K8}{E5)R#&)u7zpx2}M%bnrdRyG]|~)3j7KB0]N@ng"

def decrypt(ciphertext_full):
    # 支持带尾部字段的格式，如 $10$salt$hash$Ys=$
    s = ciphertext_full.strip()
    parts = s.split('$')
    # parts[0]='' parts[1]='10' parts[2]=salt parts[3]=hash ...
    if len(parts) < 4 or parts[1] != '10':
        return None
    salt_str = parts[2]
    h = parts[3]

    salt_int = int(salt_str, 16) & 0x3FF
    pad = (4 - len(h) % 4) % 4
    cipher = base64.b64decode(h + "=" * pad)
    key = S1[salt_int:salt_int+16]
    iv  = S2[salt_int:salt_int+16]

    result = subprocess.run(
        ['openssl', 'enc', '-aes-128-cfb', '-d', '-nosalt',
         '-K', key.hex(), '-iv', iv.hex()],
        input=cipher, capture_output=True
    )
    if result.returncode != 0:
        return None
    return result.stdout.decode(errors='replace')

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("用法: python3 ruijie_decrypt.py '$10$salt$hash$'")
        print("示例: python3 ruijie_decrypt.py '$10$27b$28uyR+Uvk3vW$'")
        sys.exit(1)
    pw = decrypt(sys.argv[1])
    if pw:
        print(f"明文: {pw}")
    else:
        print("解密失败")
