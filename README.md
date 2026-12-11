# esafe-decrypt

亿赛通（E-SafeNet）LZO 模式离线解密小工具。

## 用法

`dist/esafe-decrypt.exe`（C# / .NET Framework 4.x，约 13 KB，单文件、内嵌密钥）：

- 拖入加密文件或文件夹（可多选、可递归），结果写在原位置，文件名带「已解密」；
- 或命令行：`esafe-decrypt.exe <文件或目录>...`；
- 已解密的文件自动跳过；非加密文件逐个报错，不影响其余文件。

Python 版（可离线恢复密钥）：

```bash
pip install lzokay
python esafe-decrypt.py recover <明文> <密文> key.bin
python esafe-decrypt.py decrypt key.bin <密文> <输出>
```

## 构建

```powershell
powershell -File build.ps1          # 内嵌 esafe-key.bin，生成 dist/esafe-decrypt.exe
powershell -File build.ps1 -NoKey   # 不内嵌，运行时读取 exe 同目录的 esafe-key.bin
```

需要 512 字节的 `esafe-key.bin`：密钥全公司通用，可从任意同源「明文 + 密文」文件对恢复后放入本目录。带内嵌密钥的 exe 等同于携带密钥，不要外传或提交；`esafe-key.bin` 与 `dist/` 均被 git 忽略。

## 格式

17 字节头（首字节 `0x62` 表示 LZO；字节 4–5 为数据偏移，如 425）后补零；偏移至第 511 字节为首块 LZO1X 压缩数据；第 512 字节起每 512 字节与同一密钥循环异或。
