// 亿赛通（E-SafeNet）LZO 模式离线解密小工具 —— 单文件 C# WinForms，兼容 .NET Framework 4.x。
// 编译：powershell -File build.ps1（默认不内嵌密钥；-WithKey 可内嵌，仅限自用）
// 用法：拖入加密文件/文件夹，或 esafe-decrypt.exe <文件或目录>...

using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

internal static class EsafeCrypto
{
    private const int Block = 512;

    internal static string KeyPath()
    {
        return Path.Combine(Path.GetDirectoryName(Application.ExecutablePath), "esafe-key.bin");
    }

    internal static byte[] LoadKey()
    {
        string side = KeyPath();
        if (File.Exists(side))
        {
            byte[] k = File.ReadAllBytes(side);
            if (k.Length == Block) return k;
        }
        if (KeyData.Key != null && KeyData.Key.Length == Block) return KeyData.Key;
        return null;
    }

    // 由同源的「明文 + 密文」对恢复密钥；第 2、3 块相互校验确认同源
    internal static byte[] RecoverKey(byte[] plain, byte[] cipher)
    {
        if (plain.Length < 3 * Block || cipher.Length < 3 * Block)
            throw new InvalidDataException("文件过小：至少需要 3 个 512 字节块（1536 字节）");
        byte[] key = new byte[Block];
        for (int i = 0; i < Block; i++) key[i] = (byte)(plain[Block + i] ^ cipher[Block + i]);
        for (int i = 0; i < Block; i++)
            if ((byte)(plain[2 * Block + i] ^ cipher[2 * Block + i]) != key[i])
                throw new InvalidDataException("密钥校验失败：两个文件不同源（明文与密文不匹配）");
        return key;
    }

    internal static byte[] Decrypt(byte[] cipher, byte[] key)
    {
        if (cipher.Length < Block) throw new InvalidDataException("文件过小，不是加密文档");
        if (cipher[0] != 0x62 || cipher[1] != 0x14 || cipher[2] != 0x23 ||
            cipher[3] != 0x65 || cipher[11] != 0x01)
            throw new InvalidDataException("不是 E-SafeNet LZO 加密格式");
        int offset = cipher[4] | (cipher[5] << 8);
        if (offset < 16 || offset >= Block) throw new InvalidDataException("文件头偏移异常");

        byte[] packed = new byte[Block - offset];
        for (int i = 0; i < packed.Length; i++) packed[i] = (byte)(cipher[offset + i] ^ key[i]);
        byte[] head = Lzo1xDecompress(packed, packed.Length, Block);

        byte[] plain = new byte[cipher.Length];
        Buffer.BlockCopy(head, 0, plain, 0, Block);
        for (int i = Block; i < cipher.Length; i++) plain[i] = (byte)(cipher[i] ^ key[i % Block]);
        return plain;
    }

    // LZO1X 解压（移植自 LZO 2.10 lzo1x_d.ch 的 lzo1x_decompress_safe，仅保留本格式需要的有界检查）
    private static byte[] Lzo1xDecompress(byte[] src, int srcLen, int outLen)
    {
        byte[] dst = new byte[outLen];
        int ip = 0, op = 0, t = 0, m;
        int state; // 0=主循环 1=匹配 2=首个字面量段 3=匹配结束 4=首段后读控制字节 5=短字面量

        if (srcLen > 0 && src[0] > 17)
        {
            t = src[ip++] - 17;
            if (t < 4) state = 5;
            else
            {
                CopyLiterals(src, ref ip, dst, ref op, t, outLen, srcLen);
                state = 4;
            }
        }
        else state = 0;

        for (;;)
        {
            // 与 lzokay.decompress(data, 512) 一致：输出填满即视为结束，不要求流尾标记
            if (op == outLen) break;

            if (state == 0)
            {
                NeedIn(ip, 1, srcLen);
                t = src[ip++];
                if (t >= 16) { state = 1; continue; }
                if (t == 0)
                {
                    for (;;)
                    {
                        NeedIn(ip, 1, srcLen);
                        if (src[ip] != 0) break;
                        t += 255;
                        ip++;
                    }
                    t += 15 + src[ip++];
                }
                CopyLiterals(src, ref ip, dst, ref op, t + 3, outLen, srcLen);
                state = 4;
                continue;
            }

            if (state == 4) // 首个字面量段后：读匹配控制字节
            {
                NeedIn(ip, 1, srcLen);
                t = src[ip++];
                if (t >= 16) { state = 1; continue; }
                NeedIn(ip, 1, srcLen);
                m = op - (1 + 0x0800) - (t >> 2) - (src[ip++] << 2);
                CheckMatch(m, op);
                CopyMatch3(dst, ref op, m, outLen);
                state = 3;
                continue;
            }

            if (state == 1)
            {
                if (t >= 64) // M2
                {
                    NeedIn(ip, 1, srcLen);
                    m = op - 1 - ((t >> 2) & 7) - (src[ip++] << 3);
                    t = (t >> 5) - 1;
                }
                else if (t >= 32) // M3
                {
                    t &= 31;
                    if (t == 0)
                    {
                        for (;;)
                        {
                            NeedIn(ip, 1, srcLen);
                            if (src[ip] != 0) break;
                            t += 255;
                            ip++;
                        }
                        t += 31 + src[ip++];
                    }
                    NeedIn(ip, 2, srcLen);
                    m = op - 1 - ((src[ip] >> 2) + (src[ip + 1] << 6));
                    ip += 2;
                }
                else if (t >= 16) // M4
                {
                    m = op - ((t & 8) << 11);
                    t &= 7;
                    if (t == 0)
                    {
                        for (;;)
                        {
                            NeedIn(ip, 1, srcLen);
                            if (src[ip] != 0) break;
                            t += 255;
                            ip++;
                        }
                        t += 7 + src[ip++];
                    }
                    NeedIn(ip, 2, srcLen);
                    m -= (src[ip] >> 2) + (src[ip + 1] << 6);
                    ip += 2;
                    if (m == op) break; // 流结束标记
                    m -= 0x4000;
                }
                else // M1：定长 2 字节（仅首个字面量段后的 M1 为 3 字节）
                {
                    NeedIn(ip, 1, srcLen);
                    m = op - 1 - (t >> 2) - (src[ip++] << 2);
                    CheckMatch(m, op);
                    CopyMatch2(dst, ref op, m, outLen);
                    state = 3;
                    continue;
                }
                CheckMatch(m, op);
                CopyMatch(dst, ref op, m, t, outLen);
                state = 3;
                continue;
            }

            if (state == 3) // 匹配结束：低 2 位给出随后的短字面量个数
            {
                if (ip < 2) throw new InvalidDataException("LZO 数据损坏");
                t = src[ip - 2] & 3;
                if (t == 0) { state = 0; continue; }
                state = 5;
                continue;
            }

            // state == 5：复制 1~3 个短字面量，随后必为匹配
            CopyLiterals(src, ref ip, dst, ref op, t, outLen, srcLen);
            NeedIn(ip, 1, srcLen);
            t = src[ip++];
            state = 1;
        }

        if (op != outLen) throw new InvalidDataException("LZO 解压长度不符");
        return dst;
    }

    private static void CopyLiterals(byte[] src, ref int ip, byte[] dst, ref int op,
                                     int count, int outLen, int srcLen)
    {
        NeedOut(op, count, outLen);
        NeedIn(ip, count, srcLen);
        for (int i = 0; i < count; i++) dst[op++] = src[ip++];
    }

    // M2/M3/M4：复制 count + 2 字节（count 为长度编码值，count >= 1）
    private static void CopyMatch(byte[] dst, ref int op, int m, int count, int outLen)
    {
        NeedOut(op, count + 2, outLen);
        dst[op++] = dst[m++];
        dst[op++] = dst[m++];
        for (int i = 0; i < count; i++) dst[op++] = dst[m++];
    }

    // M1（首个字面量段后）：定长 3 字节
    private static void CopyMatch3(byte[] dst, ref int op, int m, int outLen)
    {
        NeedOut(op, 3, outLen);
        dst[op++] = dst[m++];
        dst[op++] = dst[m++];
        dst[op++] = dst[m++];
    }

    // M1：定长 2 字节
    private static void CopyMatch2(byte[] dst, ref int op, int m, int outLen)
    {
        NeedOut(op, 2, outLen);
        dst[op++] = dst[m++];
        dst[op++] = dst[m++];
    }

    private static void CheckMatch(int m, int op)
    {
        if (m < 0 || m >= op) throw new InvalidDataException("LZO 回溯越界");
    }

    private static void NeedOut(int op, int n, int outLen)
    {
        if (n < 0 || (long)op + n > outLen) throw new InvalidDataException("LZO 输出溢出");
    }

    private static void NeedIn(int ip, int n, int srcLen)
    {
        if (n < 0 || (long)ip + n > srcLen) throw new InvalidDataException("LZO 数据越界");
    }
}

internal sealed class MainForm : Form
{
    private readonly TextBox log;
    private readonly Label status;
    private bool busy;

    public MainForm(string[] args)
    {
        Text = "亿赛通解密";
        ClientSize = new Size(520, 360);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        Font = SystemFonts.MessageBoxFont;
        AllowDrop = true;

        var drop = new Label
        {
            Dock = DockStyle.Top,
            Height = 72,
            TextAlign = ContentAlignment.MiddleCenter,
            Text = "把加密文件或文件夹拖到这里\n（可多选；双击此处也可选择文件）",
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = Color.White,
            ForeColor = Color.DimGray
        };
        drop.AllowDrop = true;
        drop.DragEnter += OnDragEnter;
        drop.DragDrop += OnDragDrop;
        drop.DoubleClick += OnPick;

        var buttons = new Panel { Dock = DockStyle.Bottom, Height = 36, Padding = new Padding(8, 5, 8, 5) };
        var pick = new Button { Text = "选择文件…", Dock = DockStyle.Left, Width = 110 };
        pick.Click += OnPick;
        var recover = new Button { Text = "恢复密钥…", Dock = DockStyle.Right, Width = 100 };
        recover.Click += OnRecover;
        var tip = new Label
        {
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(10, 0, 0, 0),
            ForeColor = Color.DimGray,
            Text = "解密结果保存在原位置，文件名带“已解密”"
        };
        buttons.Controls.Add(tip);
        buttons.Controls.Add(pick);
        buttons.Controls.Add(recover);

        status = new Label { Dock = DockStyle.Bottom, Height = 22, Text = "", Padding = new Padding(9, 4, 0, 0) };

        log = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = Color.White
        };

        Controls.Add(log);
        Controls.Add(status);
        Controls.Add(buttons);
        Controls.Add(drop);

        DragEnter += OnDragEnter;
        DragDrop += OnDragDrop;

        Shown += delegate
        {
            if (args.Length > 0) Run(args);
            else if (EsafeCrypto.LoadKey() == null)
                status.Text = "未找到密钥：点「恢复密钥…」生成，或把 esafe-key.bin 放在程序旁边";
        };
    }

    private void OnDragEnter(object sender, DragEventArgs e)
    {
        e.Effect = !busy && e.Data.GetDataPresent(DataFormats.FileDrop)
            ? DragDropEffects.Copy : DragDropEffects.None;
    }

    private void OnDragDrop(object sender, DragEventArgs e)
    {
        string[] paths = e.Data.GetData(DataFormats.FileDrop) as string[];
        if (paths != null && paths.Length > 0) Run(paths);
    }

    private void OnPick(object sender, EventArgs e)
    {
        using (var dlg = new OpenFileDialog { Multiselect = true, Title = "选择要解密的文件" })
            if (dlg.ShowDialog(this) == DialogResult.OK) Run(dlg.FileNames);
    }

    private void OnRecover(object sender, EventArgs e)
    {
        if (busy) return;
        string plain = PickFile("选择明文文件（原始的、未加密的文件）");
        if (plain == null) return;
        string cipher = PickFile("选择它对应的加密文件");
        if (cipher == null) return;
        try
        {
            byte[] key = EsafeCrypto.RecoverKey(File.ReadAllBytes(plain), File.ReadAllBytes(cipher));
            string path = EsafeCrypto.KeyPath();
            File.WriteAllBytes(path, key);
            log.AppendText("✓ 密钥已保存：" + path + Environment.NewLine);
            log.SelectionStart = log.TextLength;
            log.ScrollToCaret();
            status.Text = "密钥已保存并载入，可开始解密";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "恢复密钥失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private string PickFile(string title)
    {
        using (var dlg = new OpenFileDialog { Title = title })
            return dlg.ShowDialog(this) == DialogResult.OK ? dlg.FileName : null;
    }

    private void Run(string[] paths)
    {
        if (busy) return;
        byte[] key = EsafeCrypto.LoadKey();
        if (key == null)
        {
            MessageBox.Show(this,
                "未找到密钥：请先点「恢复密钥…」生成，或把 esafe-key.bin 放在程序同一目录。",
                "亿赛通解密", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        busy = true;
        status.Text = "解密中…";

        ThreadPool.QueueUserWorkItem(delegate
        {
            var sb = new StringBuilder();
            int ok = 0, fail = 0, skip = 0;
            foreach (string path in Expand(paths))
            {
                string name = Path.GetFileName(path);
                if (name.IndexOf("已解密", StringComparison.Ordinal) >= 0 ||
                    name.Equals("esafe-key.bin", StringComparison.OrdinalIgnoreCase))
                {
                    skip++;
                    continue;
                }
                try
                {
                    byte[] plain = EsafeCrypto.Decrypt(File.ReadAllBytes(path), key);
                    string outPath = UniquePath(Path.Combine(
                        Path.GetDirectoryName(path),
                        Path.GetFileNameWithoutExtension(name) + "(已解密)" + Path.GetExtension(name)));
                    File.WriteAllBytes(outPath, plain);
                    ok++;
                    sb.AppendLine("✓ " + name + "  →  " + Path.GetFileName(outPath) +
                                  "  (" + plain.Length + " 字节)");
                }
                catch (Exception ex)
                {
                    fail++;
                    sb.AppendLine("✗ " + path + "：" + ex.Message);
                }
            }

            try
            {
                BeginInvoke((Action)delegate
                {
                    log.AppendText(sb.ToString());
                    log.SelectionStart = log.TextLength;
                    log.ScrollToCaret();
                    status.Text = "完成：成功 " + ok + "，失败 " + fail +
                                  (skip > 0 ? "，跳过 " + skip : "");
                    busy = false;
                });
            }
            catch (InvalidOperationException) { /* 窗口已关闭 */ }
        });
    }

    private static IEnumerable<string> Expand(string[] paths)
    {
        var files = new List<string>();
        foreach (string p in paths)
        {
            if (Directory.Exists(p))
            {
                try { files.AddRange(Directory.GetFiles(p, "*", SearchOption.AllDirectories)); }
                catch { /* 忽略无权限的子目录 */ }
            }
            else if (File.Exists(p)) files.Add(p);
        }
        return files;
    }

    private static string UniquePath(string path)
    {
        if (!File.Exists(path)) return path;
        string dir = Path.GetDirectoryName(path);
        string stem = Path.GetFileNameWithoutExtension(path);
        string ext = Path.GetExtension(path);
        for (int i = 2; ; i++)
        {
            string p = Path.Combine(dir, stem + "-" + i + ext);
            if (!File.Exists(p)) return p;
        }
    }
}

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new MainForm(args));
    }
}
