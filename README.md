# esafe-decrypt

亿赛通（E-SafeNet）LZO 模式离线解密小工具。

> **免责声明**：本工具仅供学习研究，以及恢复使用者本人合法拥有或经授权访问的文件。请遵守所在单位制度与法律法规；本仓库不提供密钥或样本文件，作者不对使用后果承担责任。

## 用法

`dist/esafe-decrypt.exe`（C# / .NET Framework 4.x，单文件，不含密钥）：

1. 首次使用点「恢复密钥…」，依次选择任意一对同源的「明文文件」和「加密文件」；密钥保存为 exe 同目录的 `esafe-key.bin`，之后自动复用；
2. 拖入加密文件或文件夹（可多选、可递归），结果写在原位置，文件名带「已解密」；
3. 也可命令行：`esafe-decrypt.exe <文件或目录>...`。

已解密的文件自动跳过；非加密文件逐个报错，不影响其余文件。

Python 版（同样可离线恢复密钥）：

```bash
pip install lzokay
python esafe-decrypt.py recover <明文> <密文> key.bin
python esafe-decrypt.py decrypt key.bin <密文> <输出>
```

## 构建

```powershell
powershell -File build.ps1           # 不内嵌密钥，生成 dist/esafe-decrypt.exe
powershell -File build.ps1 -WithKey  # 内嵌本目录的 esafe-key.bin（仅供自用，不要发布）
```

密钥为 512 字节、同一部署内通用，由使用者用「恢复密钥…」从自己有权访问的文件对生成。本仓库不提供密钥；`esafe-key.bin` 与 `dist/` 均被 git 忽略。

## 格式

17 字节头（首字节 `0x62` 表示 LZO；字节 4–5 为数据偏移，如 425）后补零；偏移至第 511 字节为首块 LZO1X 压缩数据；第 512 字节起每 512 字节与同一密钥循环异或。

## 许可证

GPL-2.0-or-later，见 [LICENSE](LICENSE)。

