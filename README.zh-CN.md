# 锐捷 RGOS `$10$` 密码解密

针对锐捷（Ruijie）RGOS 设备配置文件中 `$10$<salt>$<hash>$` 密码格式的完整逆向分析与可用解密工具。配置文件中该字段显示为 `password 7`。

> **一句话总结：** 这不是哈希，而是 **AES-128-CFB 加密**，密钥和 IV 来自硬编码在每台设备固件里的**固定静态表**。任何这种格式的密码都能被**瞬间解密**——不需要暴力破解，不需要字典，也不需要 GPU。

[English version here](README.md)

## 示例

```bash
$ python3 ruijie_type10_decrypt.py '$10$27b$28uyR+Uvk3vW$'
Ruijie123
```

```
username root password 7 $10$27b$28uyR+Uvk3vW$
                          ^^^^^^^^^^^^^^^^^^^^^
                          解密结果为 "Ruijie123"
```

## 背景

锐捷复用了 Cisco 的 `password 7` 这一标签，容易造成误解——**这并不是**经典的 Cisco "Type 7" 固定表 XOR 混淆算法。实际存储的格式是 `$10$<salt>$<base64>$`，表面上看起来像 crypt(3) 风格的加盐哈希（比如 `$1$...$` 这种 MD5-crypt），但它实际上是完全**可逆的对称加密**，而不是单向哈希。

本仓库记录了完整的破解过程——从收集已知明文密文对，到拆解设备固件，再到反编译对应的共享库并逐字节确认算法。

## 算法原理

```
格式：  $10$<salt>$<base64(密文)>$

offset = int(salt, 16) & 0x3FF         # salt 转整数，限制在 0~1023 范围内
key    = TABLE_KEY[offset : offset+16]   # AES-128 密钥
iv     = TABLE_IV [offset : offset+16]   # AES-128 CFB 模式的 IV
密文    = AES-128-CFB-加密(密码, key, iv)
输出    = base64(密文)
```

- `salt` 是一个随机的 3 位十六进制字符串，明文存储。
- `TABLE_KEY` 和 `TABLE_IV` 是两个**固定的 1088 字节 ASCII 字符串**，硬编码在固件中（见下文）。salt 只是这两个表的索引——除了"拿到固件"之外，没有任何其他秘密可言。
- 密文长度始终等于明文长度（这是流模式分组密码加密的典型特征，此处为 CFB 模式），这是判断"这不是哈希"的第一个重要线索。

两个表直接内嵌在 [`ruijie_type10_decrypt.py`](ruijie_type10_decrypt.py) 以及独立的 [`ruijie_decrypt.py`](ruijie_decrypt.py)（依赖 openssl 命令行的版本）中。

### 密钥材料的来源

通过拆解锐捷 **NBR6235-E** 网关的固件获取，固件版本为
`NBR_RGOS11.9(6)B17P3_NBR6200-6135-E_13130706_install.bin`：

```
RPM 安装包
  └─ gzip 压缩的 cpio 归档
       └─ rootfs.ext3
            └─ /lib64/libpassword_policy.so.1.0.0   （AArch64 ELF，45272 字节）
                 ├─ login_password_encrypt()   @ 0x6570
                 ├─ login_password_decrypt()   @ 0x6fc0
                 └─ sub_5810()                 (AES_set_encrypt_key + AES_cfb128_encrypt)
```

通过 [Hex-Rays](https://hex-rays.com/)（借助 [dogbolt.org](https://dogbolt.org) 在线平台）反编译 `login_password_encrypt`，可以看到两个固定表按 `salt & 0x3FF` 切片后传入 `sub_5810`，而后者实际上只是对 OpenSSL 的 `AES_set_encrypt_key` + `AES_cfb128_encrypt` 做了一层简单封装：

```c
// login_password_encrypt（简化版）
v19 = &TABLE_KEY[offset];
v20 = TABLE_IV[offset];
sub_5810(password, len, /* key */ v19, /* iv */ v20, output);

// sub_5810
AES_set_encrypt_key(key, 128, aes_ks);
AES_cfb128_encrypt(input, output, len, aes_ks, iv, &num, AES_ENCRYPT);
```

## 文件说明

| 文件 | 说明 |
|---|---|
| [`ruijie_type10_decrypt.py`](ruijie_type10_decrypt.py) | 纯 Python 实现的加解密工具，依赖 `pycryptodome`，无需额外工具 |
| [`ruijie_decrypt.py`](ruijie_decrypt.py) | 仅解密版本，调用系统 `openssl` 命令行而非 Python 加密库 |
| [`RESEARCH.md`](RESEARCH.md) | 完整的逆向过程记录（英文）：如何收集明密文对、如何拆解固件、如何确认算法 |
| [`README.zh-CN.md`](README.zh-CN.md) | 本文件（中文版说明） |

## 使用方法

```bash
pip install pycryptodome
python3 ruijie_type10_decrypt.py '$10$27b$28uyR+Uvk3vW$'
# Ruijie123
```

或者，无需任何 Python 第三方依赖（需要 `$PATH` 中有 `openssl` 命令行工具）：

```bash
python3 ruijie_decrypt.py '$10$27b$28uyR+Uvk3vW$'
```

也可以反向加密（用于生成测试向量 / 自我验证）：

```python
from ruijie_type10_decrypt import encrypt
encrypt("Ruijie123", "27b")
# '$10$27b$28uyR+Uvk3vW$'
```

## 已验证的测试样本

| 明文 | Salt | 密文（hash 部分） |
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

## 安全性影响

| 项目 | 说明 |
|---|---|
| 算法 | AES-128-CFB |
| 可逆性 | **完全可逆** —— 无需暴力破解 |
| 密钥保密性 | **不存在** —— 密钥/IV 表是每台设备固件里都一样的静态常量 |
| 实际能防住什么 | 只能防住"直接用肉眼扫一眼 `show running-config`"，仅此而已 |
| 风险 | 任何拿到 (a) 本仓库，或 (b) 设备固件的人，都能瞬间还原任意 `$10$` 格式的密码 |

这**不是**一种安全的密码存储方式。如果你在维护锐捷设备，在做威胁建模时应把所有 `password 7` / `$10$...$` 格式存储的内容视同明文对待。改用单向 KDF（scrypt、PBKDF2、bcrypt——锐捷自己的 Type 9 用的就是 scrypt）就不会有这个问题。

## 适用范围 / 本仓库不涉及的内容

- 本仓库只针对 **`$10$`** 这一种格式。锐捷设备同时也支持 `secret 5`（标准 Unix MD5-crypt，`$1$salt$hash` 格式），这**确实**是真正的单向哈希，本仓库的方法**无法**破解它。
- 不同产品线、不同 RGOS 版本之间固件和库文件可能存在差异。本仓库中的两个表是从特定固件版本（`NBR_RGOS11.9(6)B17P3`，运行于 NBR6235-E）提取的；其他版本可能使用不同的表内容，但考虑到该格式本身带有版本标记（`$10$`），整体算法逻辑预计是一致的。

## 相关工作——以及为什么这是一个不同的问题

搜索后发现了一个已有的公开锐捷密码恢复工具：
[`zzxzhuo/Ruijie-Type7-Password-Decrypt`](https://github.com/zzxzhuo/Ruijie-Type7-Password-Decrypt)。
该项目针对的是一个确实不同、更老的方案：**对单个固定常量字符串做 Vigenère/XOR 加密**，思路上和 Cisco 真正的 "Type 7" 一致。那个项目值得一读，但它并不适用于本仓库记录的这种格式。

一旦知道要看什么，两种方案其实很容易区分：

| | Cisco 风格 Type 7（`zzxzhuo` 的目标） | 本仓库（`$10$...$`） |
|---|---|---|
| 存储形式 | `password 7 <十六进制数字>` | `password 7 $10$<salt>$<base64>$` |
| Salt | 2位十进制数，索引一个 25 字符的常量 | 3位十六进制数，索引两个 1088 字节表中的 1024 字节窗口 |
| 加密方式 | 重复密钥 XOR（Vigenère） | AES-128 CFB 模式 |
| 输出编码 | 原始十六进制 | Base64 |
| 密钥材料大小 | 一个约 25 字节的字符串 | 两个 1088 字节的表（密钥来源 + IV 来源） |

在撰写本文之前的研究过程中，没有找到任何公开的针对 `$10$`/AES-CFB 方案的分析文章或工具——目前网上能搜到的关于锐捷 `password 7` 的内容，要么描述的是 Cisco 风格的 XOR 变体，要么是厂商命令参考文档（只说密码"已加密"但没给出具体算法细节），要么就是不相关的内容（比如 portal/SAM 认证漏洞）。如果你找到了确实覆盖这个具体格式的在先研究，欢迎提 issue 告知，会标注引用来源。

## 免责声明

本仓库发布目的是用于安全研究、审计以及合法的密码找回场景（例如找回自己设备忘记的密码，或向厂商演示此项发现）。请勿将其用于你没有所有权或授权测试的系统。
