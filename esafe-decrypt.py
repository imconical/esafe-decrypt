"""E-SafeNet（亿赛通）LZO 模式离线解密。

格式：17 字节头（首字节 0x62 = LZO，字节 4-5 为数据偏移，如 425）+ 补零；
偏移至 511 字节为首块 LZO1X 压缩数据；512 字节起每 512 字节与同一密钥循环异或。
密钥全公司通用，可由任意「明文 + 密文」同源文件对恢复。

用法：
  python esafe-decrypt.py recover <明文> <密文> <key.bin>
  python esafe-decrypt.py decrypt <key.bin> <密文> <输出>

依赖：pip install lzokay
"""
import sys
from pathlib import Path

import lzokay

BLOCK = 512
MAGIC = bytes([0x14, 0x23, 0x65])


def recover(plain: bytes, cipher: bytes) -> bytes:
    key = bytes(p ^ c for p, c in zip(plain[BLOCK:2 * BLOCK], cipher[BLOCK:2 * BLOCK]))
    if bytes(p ^ c for p, c in zip(plain[2 * BLOCK:3 * BLOCK], cipher[2 * BLOCK:3 * BLOCK])) != key:
        raise SystemExit("密钥校验失败：明文与密文不同源")
    return key


def decrypt(cipher: bytes, key: bytes) -> bytes:
    mode, offset = cipher[0], cipher[4] | (cipher[5] << 8)
    if mode != 0x62 or cipher[1:4] != MAGIC or cipher[11] != 0x01:
        raise SystemExit("不是 E-SafeNet LZO 容器")
    first = lzokay.decompress(bytes(x ^ k for x, k in zip(cipher[offset:BLOCK], key)), BLOCK)
    if len(first) != BLOCK:
        raise SystemExit("首块 LZO 解压失败")
    rest = bytearray()
    for off in range(BLOCK, len(cipher), BLOCK):
        rest += bytes(x ^ k for x, k in zip(cipher[off:off + BLOCK], key))
    return first + bytes(rest)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "recover":
        key = recover(Path(sys.argv[2]).read_bytes(), Path(sys.argv[3]).read_bytes())
        Path(sys.argv[4]).write_bytes(key)
        print(f"密钥已写入 {sys.argv[4]}")
    elif len(sys.argv) == 5 and sys.argv[1] == "decrypt":
        data = decrypt(Path(sys.argv[3]).read_bytes(), Path(sys.argv[2]).read_bytes())
        Path(sys.argv[4]).write_bytes(data)
        print(f"已解密 {sys.argv[3]} -> {sys.argv[4]}（{len(data)} 字节，头 {data[:4].hex()}）")
    else:
        print(__doc__)
        sys.exit(2)
