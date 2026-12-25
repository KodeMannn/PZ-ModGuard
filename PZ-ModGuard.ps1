# =================================================================
# Project Zomboid - Advanced Java & Binary Mod Guard
# Version 3.0.1
# Standalone PowerShell scanner invoked by PZ-ModGuard.bat (-File).
# DISCLAIMER: Provided 'AS IS' for heuristic security analysis.
# No scanner guarantees 100% threat detection. Mod at your risk.
# =================================================================

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$encoding = [System.Text.Encoding]::GetEncoding("ISO-8859-1")

Clear-Host
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "       PROJECT ZOMBOID - ADVANCED JAVA & BINARY MOD GUARD        " -ForegroundColor Cyan
Write-Host "                        Version 3.0.1                            " -ForegroundColor DarkCyan
Write-Host "            Discord: https://discord.gg/5rmsnwMPez               " -ForegroundColor DarkGray
Write-Host "   Coded with the assistance of Google Gemini and Claude Code    " -ForegroundColor DarkGray
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " DISCLAIMER: Provided 'AS IS' for heuristic security analysis.   " -ForegroundColor DarkGray
Write-Host " No scanner guarantees 100% threat detection. Mod at your risk.  " -ForegroundColor DarkGray
Write-Host "=================================================================" -ForegroundColor Cyan

# 1. JVM Class File Constant Pool Parser (compiled once at startup by the C# compiler built into Windows)
Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

// Fast, zero-backtracking Aho-Corasick multi-pattern byte automaton (ASCII case-insensitive).
// Scans 100+ MB binaries against 150+ ASCII + UTF-16LE patterns in a SINGLE linear pass.
public sealed class PzmgMatcher {
    private sealed class Node {
        public Dictionary<byte, int> Next = new Dictionary<byte, int>();
        public int Fail;
        public List<int> Outputs;
    }
    private readonly List<Node> _nodes = new List<Node>();
    private readonly string[] _labels;
    private readonly int[] _rootNext = new int[256];
    private readonly bool _foldCase;

    public PzmgMatcher(string[] patterns, bool includeUtf16, bool foldCase) {
        _foldCase = foldCase;
        _nodes.Add(new Node());
        var labels = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string p in patterns) {
            if (string.IsNullOrEmpty(p) || !seen.Add(p)) continue;
            int id = labels.Count;
            labels.Add(p);
            string pl = foldCase ? p.ToLowerInvariant() : p;
            Insert(Encoding.GetEncoding("ISO-8859-1").GetBytes(pl), id);
            if (includeUtf16) {
                Insert(Encoding.Unicode.GetBytes(pl), id);
            }
        }
        _labels = labels.ToArray();
        Build();
    }

    private void Insert(byte[] pat, int id) {
        int cur = 0;
        for (int i = 0; i < pat.Length; i++) {
            byte b = pat[i];
            int nxt;
            if (!_nodes[cur].Next.TryGetValue(b, out nxt)) {
                nxt = _nodes.Count;
                _nodes.Add(new Node());
                _nodes[cur].Next[b] = nxt;
            }
            cur = nxt;
        }
        if (_nodes[cur].Outputs == null) _nodes[cur].Outputs = new List<int>();
        _nodes[cur].Outputs.Add(id);
    }

    private void Build() {
        var q = new Queue<int>();
        for (int i = 0; i < 256; i++) _rootNext[i] = 0;
        foreach (var kv in _nodes[0].Next) {
            _rootNext[kv.Key] = kv.Value;
            _nodes[kv.Value].Fail = 0;
            q.Enqueue(kv.Value);
        }
        while (q.Count > 0) {
            int u = q.Dequeue();
            foreach (var kv in _nodes[u].Next) {
                byte b = kv.Key;
                int v = kv.Value;
                int f = _nodes[u].Fail;
                int fn;
                while (f != 0 && !_nodes[f].Next.TryGetValue(b, out fn)) f = _nodes[f].Fail;
                if (_nodes[f].Next.TryGetValue(b, out fn) && fn != v) _nodes[v].Fail = fn;
                else _nodes[v].Fail = 0;
                var fout = _nodes[_nodes[v].Fail].Outputs;
                if (fout != null) {
                    if (_nodes[v].Outputs == null) _nodes[v].Outputs = new List<int>(fout);
                    else _nodes[v].Outputs.AddRange(fout);
                }
                q.Enqueue(v);
            }
        }
    }

    public void Search(byte[] data, int length, HashSet<string> found) {
        int state = 0;
        for (int i = 0; i < length; i++) {
            byte b = data[i];
            if (_foldCase && b >= 65 && b <= 90) b = (byte)(b + 32);
            if (state == 0) {
                state = _rootNext[b];
            } else {
                int nxt;
                while (state != 0 && !_nodes[state].Next.TryGetValue(b, out nxt)) state = _nodes[state].Fail;
                if (!_nodes[state].Next.TryGetValue(b, out nxt)) nxt = _rootNext[b];
                state = nxt;
            }
            var outs = _nodes[state].Outputs;
            if (outs != null) {
                for (int j = 0; j < outs.Count; j++) found.Add(_labels[outs[j]]);
            }
        }
    }

    public void SearchString(string s, HashSet<string> found) {
        if (string.IsNullOrEmpty(s)) return;
        byte[] bytes = Encoding.UTF8.GetBytes(s);
        Search(bytes, bytes.Length, found);
    }
}

public static class PzmgClassFile {
    static int U16(byte[] b, int o) { return (b[o] << 8) | b[o + 1]; }

    static PzmgMatcher _t1TextMatcher;
    static PzmgMatcher _t1UtfMatcher;
    static PzmgMatcher _natT1Matcher;
    static PzmgMatcher _natAllMatcher;
    static PzmgMatcher _luaMatcher;
    static HashSet<string> _t2RefsSet;
    static HashSet<string> _t2NamesSet;
    static string[] _t1Arr;
    static string[] _t1UtfArr;
    static string[] _luaArr;
    static readonly object _initLock = new object();

    public static void InitMatchers(string[] t1, string[] t1Utf, string[] t2Refs, string[] t2Names, string[] dangerApis, string[] luaT1) {
        lock (_initLock) {
            _t1Arr = t1;
            _t1UtfArr = t1Utf;
            _luaArr = luaT1;
            _t1TextMatcher = new PzmgMatcher(t1, false, true);
            _t1UtfMatcher = new PzmgMatcher(t1Utf, false, true);
            _natT1Matcher = new PzmgMatcher(t1, true, true);
            var combined = new List<string>(t1);
            combined.AddRange(dangerApis);
            _natAllMatcher = new PzmgMatcher(combined.ToArray(), true, true);
            _luaMatcher = new PzmgMatcher(luaT1, false, true);
            _t2RefsSet = new HashSet<string>(t2Refs, StringComparer.Ordinal);
            _t2NamesSet = new HashSet<string>(t2Names, StringComparer.Ordinal);
        }
    }

    static readonly Regex Archive = new Regex(@"\.(jar|zip)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex Native = new Regex(@"\.(dll|exe|so(\.\d+)*|dylib|sys|scr|com|msi|cpl|pif|lnk|reg|chm|scf|application|appref-ms|msix|appx|xll|ocx|drv|ax|efi|bat|cmd|ps1|psm1|psd1|vbs|vbe|jse|wsf|wsh|hta|sh|bash|zsh)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex VersionedSo = new Regex(@"\.so\.\d+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex ZipSlip = new Regex(@"(^|[\\/])\.\.([\\/]|$)|^[\\/]|^[A-Za-z]:", RegexOptions.Compiled);
    static readonly Regex Base64Cand = new Regex(@"^[A-Za-z0-9+/]{24,}={0,2}$", RegexOptions.Compiled);
    static readonly Regex LuaEsc = new Regex(@"\\(?:x([0-9a-fA-F]{2})|([0-9]{1,3}))", RegexOptions.Compiled);
    const int MaxArchiveDepth = 5;
    const long MaxArchiveEntryBytes = 512L * 1024L * 1024L;

    public static string Sha256(byte[] b) {
        using (var h = SHA256.Create())
            return BitConverter.ToString(h.ComputeHash(b)).Replace("-", "").ToLowerInvariant();
    }

    public static string Sha256File(string path) {
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
        using (var h = SHA256.Create())
            return BitConverter.ToString(h.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
    }

    public static void ScanClass(byte[] b, string entry, List<string[]> hits) {
        if (b == null || b.Length < 10 || b[0] != 0xCA || b[1] != 0xFE || b[2] != 0xBA || b[3] != 0xBE) {
            hits.Add(new[] { "2", entry, "invalid-class", entry + " -> not a valid class file (corrupt, encrypted or disguised)", Sha256(b ?? new byte[0]) });
            return;
        }
        HashSet<string> foundT1 = null;
        HashSet<string> foundB64 = null;
        HashSet<string> foundT2Refs = null;
        HashSet<string> foundT2Names = null;
        try {
            int n = U16(b, 8), pos = 10, size = b.Length;
            string[] utf = new string[n];
            byte[] tag = new byte[n];
            int[] x = new int[n], y = new int[n];
            for (int i = 1; i < n; i++) {
                byte t = b[pos++];
                tag[i] = t;
                switch (t) {
                    case 1:
                        int len = U16(b, pos);
                        if (pos + 2 + len > size) throw new IndexOutOfRangeException();
                        string s = Encoding.UTF8.GetString(b, pos + 2, len);
                        utf[i] = s;
                        if (_t2NamesSet.Contains(s)) {
                            if (foundT2Names == null) foundT2Names = new HashSet<string>(StringComparer.Ordinal);
                            foundT2Names.Add(s);
                        }
                        pos += 2 + len;
                        break;
                    case 7: case 8: case 16: case 19: case 20:
                        x[i] = U16(b, pos); pos += 2; break;
                    case 9: case 10: case 11: case 12: case 17: case 18:
                        x[i] = U16(b, pos); y[i] = U16(b, pos + 2); pos += 4; break;
                    case 3: case 4: pos += 4; break;
                    case 5: case 6: pos += 8; i++; break;
                    case 15: pos += 3; break;
                    default: throw new InvalidDataException();
                }
            }
            if (pos > size) throw new IndexOutOfRangeException();
            for (int i = 1; i < n; i++) {
                byte t = tag[i];
                if (t == 8) {
                    string lit = utf[x[i]];
                    if (string.IsNullOrEmpty(lit)) continue;
                    string norm = lit.IndexOf("\\/", StringComparison.Ordinal) >= 0 ? lit.Replace("\\/", "/") : lit;
                    if (norm.Length >= 6) {
                        if (foundT1 == null) {
                            var tmp = new HashSet<string>(StringComparer.Ordinal);
                            _t1TextMatcher.SearchString(norm, tmp);
                            if (tmp.Count > 0) foundT1 = tmp;
                        } else {
                            _t1TextMatcher.SearchString(norm, foundT1);
                        }
                    }
                    if (lit.Length >= 24 && (lit.Length % 4 == 0) && Base64Cand.IsMatch(lit)) {
                        try {
                            byte[] dec = Convert.FromBase64String(lit);
                            var tmpB = new HashSet<string>(StringComparer.Ordinal);
                            _t1TextMatcher.Search(dec, dec.Length, tmpB);
                            if (tmpB.Count > 0) {
                                if (foundB64 == null) foundB64 = new HashSet<string>(StringComparer.Ordinal);
                                foreach (string p in tmpB) foundB64.Add(p);
                            }
                        } catch (Exception) { }
                    }
                } else if (t == 1) {
                    string s = utf[i];
                    if (s != null && s.Length >= 8) {
                        string ns = s.IndexOf("\\/", StringComparison.Ordinal) >= 0 ? s.Replace("\\/", "/") : s;
                        if (foundT1 == null) {
                            var tmp = new HashSet<string>(StringComparer.Ordinal);
                            _t1UtfMatcher.SearchString(ns, tmp);
                            if (tmp.Count > 0) foundT1 = tmp;
                        } else {
                            _t1UtfMatcher.SearchString(ns, foundT1);
                        }
                    }
                } else if (t == 9 || t == 10 || t == 11) {
                    int cls = x[i], nat = y[i];
                    if (tag[cls] != 7 || tag[nat] != 12) throw new InvalidDataException();
                    string rf = utf[x[cls]] + "." + utf[x[nat]];
                    if (_t2RefsSet.Contains(rf)) {
                        if (foundT2Refs == null) foundT2Refs = new HashSet<string>(StringComparer.Ordinal);
                        foundT2Refs.Add(rf);
                    }
                }
            }
        } catch (Exception) {
            hits.Add(new[] { "2", entry, "invalid-class", entry + " -> not a valid class file (corrupt, encrypted or disguised)", Sha256(b) });
            return;
        }
        if (foundT1 == null && foundB64 == null && foundT2Refs == null && foundT2Names == null) return;
        string hash = Sha256(b);
        if (foundT1 != null) foreach (string p in foundT1) hits.Add(new[] { "1", entry, p, entry + " -> contains '" + p + "'", hash });
        if (foundB64 != null) foreach (string p in foundB64) hits.Add(new[] { "1", entry, p, entry + " -> contains Base64-encoded '" + p + "'", hash });
        if (foundT2Refs != null) foreach (string p in foundT2Refs) hits.Add(new[] { "2", entry, p, entry + " -> calls '" + p + "'", hash });
        if (foundT2Names != null) foreach (string p in foundT2Names) hits.Add(new[] { "2", entry, p, entry + " -> references '" + p + "'", hash });
    }

    public static bool IsClassMagic(byte[] b) {
        return b != null && b.Length >= 10 && b[0] == 0xCA && b[1] == 0xFE && b[2] == 0xBA && b[3] == 0xBE;
    }

    public static bool IsZipMagic(byte[] b) {
        return b != null && b.Length >= 4 && b[0] == 0x50 && b[1] == 0x4B && b[2] == 0x03 && b[3] == 0x04;
    }

    public static bool IsLuaBytecode(byte[] b) {
        return b != null && b.Length >= 4 && b[0] == 0x1B && b[1] == (byte)'L' && b[2] == (byte)'u' && b[3] == (byte)'a';
    }

    public static bool IsNativeMagic(byte[] b) {
        if (b == null || b.Length < 4) return false;
        if (b[0] == 0x7F && b[1] == (byte)'E' && b[2] == (byte)'L' && b[3] == (byte)'F') return true;
        uint m = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        if (m == 0xFEEDFACEu || m == 0xFEEDFACFu || m == 0xCEFAEDFEu || m == 0xCFFAEDFEu) return true;
        if (b.Length >= 0x40 && b[0] == (byte)'M' && b[1] == (byte)'Z') {
            int pe = b[0x3C] | (b[0x3D] << 8) | (b[0x3E] << 16) | (b[0x3F] << 24);
            if (pe > 0 && pe <= b.Length - 4 && b[pe] == (byte)'P' && b[pe + 1] == (byte)'E' && b[pe + 2] == 0 && b[pe + 3] == 0) return true;
        }
        return false;
    }

    public static string[] ScanNativeBytes(byte[] b, bool checkDangerApis) {
        if (b == null || b.Length == 0) return new string[0];
        var found = new HashSet<string>(StringComparer.Ordinal);
        (checkDangerApis ? _natAllMatcher : _natT1Matcher).Search(b, b.Length, found);
        var arr = new string[found.Count];
        found.CopyTo(arr);
        Array.Sort(arr, StringComparer.OrdinalIgnoreCase);
        return arr;
    }

    public static string[] ScanNativeFile(string path, bool checkDangerApis) {
        var found = new HashSet<string>(StringComparer.Ordinal);
        PzmgMatcher matcher = checkDangerApis ? _natAllMatcher : _natT1Matcher;
        const int chunk = 4 << 20;
        const int overlap = 512;
        byte[] buf = new byte[chunk + overlap];
        int carry = 0;
        try {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20)) {
                while (true) {
                    int read = fs.Read(buf, carry, chunk);
                    if (read <= 0) break;
                    int total = carry + read;
                    matcher.Search(buf, total, found);
                    carry = total > overlap ? overlap : total;
                    if (total > overlap) Buffer.BlockCopy(buf, total - overlap, buf, 0, overlap);
                    else Buffer.BlockCopy(buf, 0, buf, 0, total);
                }
            }
        } catch (Exception) { return new string[0]; }
        var arr = new string[found.Count];
        found.CopyTo(arr);
        Array.Sort(arr, StringComparer.OrdinalIgnoreCase);
        return arr;
    }

    static string DecodeLuaEscapes(string s) {
        return LuaEsc.Replace(s, delegate(Match m) {
            try {
                int v = m.Groups[1].Success ? Convert.ToInt32(m.Groups[1].Value, 16) : int.Parse(m.Groups[2].Value);
                if (v >= 0 && v <= 255) return ((char)v).ToString();
            } catch (Exception) { }
            return m.Value;
        });
    }

    public static void ScanLuaBytes(byte[] b, string entry, List<string[]> hits) {
        if (b == null) return;
        bool isLbc = entry.EndsWith(".lbc", StringComparison.OrdinalIgnoreCase) || IsLuaBytecode(b);
        var matched = new HashSet<string>(StringComparer.Ordinal);
        _luaMatcher.Search(b, b.Length, matched);
        HashSet<string> escMatched = null;
        bool hasBackslash = false;
        for (int i = 0; i < b.Length; i++) { if (b[i] == 92) { hasBackslash = true; break; } }
        if (hasBackslash) {
            string txt = Encoding.GetEncoding("ISO-8859-1").GetString(b);
            string dec = DecodeLuaEscapes(txt);
            if (dec != txt) {
                byte[] decBytes = Encoding.GetEncoding("ISO-8859-1").GetBytes(dec);
                var tmp = new HashSet<string>(StringComparer.Ordinal);
                _luaMatcher.Search(decBytes, decBytes.Length, tmp);
                foreach (string p in tmp) {
                    if (!matched.Contains(p)) {
                        if (escMatched == null) escMatched = new HashSet<string>(StringComparer.Ordinal);
                        escMatched.Add(p);
                    }
                }
            }
        }
        if (!isLbc && matched.Count == 0 && escMatched == null) return;
        string hash = Sha256(b);
        if (isLbc) hits.Add(new[] { "2", entry, "lua-bytecode", entry + " -> precompiled Lua bytecode hides script source", hash });
        foreach (string p in matched) hits.Add(new[] { "1", entry, p, entry + " -> Lua script contains '" + p + "'", hash });
        if (escMatched != null) foreach (string p in escMatched) hits.Add(new[] { "1", entry, p, entry + " -> Lua script contains obfuscated '" + p + "'", hash });
    }

    // Parallel batch scan of all Lua scripts in C# (eliminates thousands of PowerShell<->.NET boundary calls)
    public static List<object[]> ScanLuaFilesParallel(string[] paths) {
        var flagged = new ConcurrentBag<object[]>();
        Parallel.ForEach(paths, delegate(string p) {
            try {
                byte[] b = File.ReadAllBytes(p);
                var hits = new List<string[]>();
                string entry = Path.GetFileName(Path.GetDirectoryName(p)) + "/" + Path.GetFileName(p);
                ScanLuaBytes(b, entry, hits);
                if (hits.Count > 0) {
                    flagged.Add(new object[] { p, Sha256(b), hits });
                }
            } catch (Exception) { }
        });
        return new List<object[]>(flagged);
    }

    // Parallel batch hashing for Workshop deduplication/scoping
    public static Dictionary<string, string> HashFilesParallel(string[] paths) {
        var map = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Parallel.ForEach(paths, delegate(string p) {
            try { map[p] = Sha256File(p); } catch (Exception) { }
        });
        return new Dictionary<string, string>(map, StringComparer.OrdinalIgnoreCase);
    }

    // Parallel batch content scan of native binaries/scripts
    public static Dictionary<string, string[]> ScanNativeFilesParallel(string[] paths, bool[] checkDangerFlags) {
        var map = new ConcurrentDictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        Parallel.For(0, paths.Length, delegate(int i) {
            map[paths[i]] = ScanNativeFile(paths[i], checkDangerFlags[i]);
        });
        return new Dictionary<string, string[]>(map, StringComparer.OrdinalIgnoreCase);
    }

    public static bool IsVersionedSo(string name) {
        return name.IndexOf(".so.", StringComparison.OrdinalIgnoreCase) >= 0 && VersionedSo.IsMatch(name);
    }

    public static string[] FindFiles(string root, string[] exts) {
        var found = new List<string>();
        var dirs = new Stack<string>();
        dirs.Push(root);
        while (dirs.Count > 0) {
            string d = dirs.Pop();
            try {
                foreach (string f in Directory.GetFiles(d)) {
                    bool matched = false;
                    for (int i = 0; i < exts.Length; i++) {
                        if (f.EndsWith(exts[i], StringComparison.OrdinalIgnoreCase)) { found.Add(f); matched = true; break; }
                    }
                    if (!matched && IsVersionedSo(f)) found.Add(f);
                }
                foreach (string sub in Directory.GetDirectories(d))
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) dirs.Push(sub);
            } catch (Exception) { }
        }
        return found.ToArray();
    }

    static byte[] ReadAll(ZipArchiveEntry e) {
        using (var s = e.Open()) using (var ms = new MemoryStream((int)Math.Min(e.Length, 1048576))) { s.CopyTo(ms); return ms.ToArray(); }
    }

    public static void ScanArchive(Stream stream, string prefix, List<string[]> hits, List<string> classHashes, int depth) {
        if (depth > MaxArchiveDepth) {
            hits.Add(new[] { "2", string.IsNullOrEmpty(prefix) ? "archive" : prefix, "nested-archive-depth", (string.IsNullOrEmpty(prefix) ? "archive" : prefix) + " -> archive nesting exceeds max depth (" + MaxArchiveDepth + ")", "" });
            return;
        }
        using (var z = new ZipArchive(stream, ZipArchiveMode.Read)) {
            foreach (ZipArchiveEntry e in z.Entries) {
                if (string.IsNullOrEmpty(e.Name) && e.FullName.EndsWith("/")) continue;
                string name = prefix + e.FullName;
                if (ZipSlip.IsMatch(e.FullName)) {
                    hits.Add(new[] { "1", name, "zip-slip", name + " -> path traversal entry inside archive (ZIP Slip)", "" });
                }
                if (e.Length > MaxArchiveEntryBytes) {
                    hits.Add(new[] { "2", name, "zip-bomb", name + " -> oversized archive entry (" + (e.Length / (1024 * 1024)) + " MB)", "" });
                    continue;
                }
                byte[] b = ReadAll(e);
                bool isClsExt = e.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase);
                if (isClsExt || IsClassMagic(b)) {
                    if (!isClsExt) {
                        hits.Add(new[] { "2", name, "disguised-class", name + " -> disguised Java class file (CAFEBABE header)", Sha256(b) });
                    }
                    if (classHashes != null && isClsExt) classHashes.Add(Sha256(b));
                    ScanClass(b, name, hits);
                } else if (Archive.IsMatch(e.FullName) || IsZipMagic(b)) {
                    try { ScanArchive(new MemoryStream(b), name + "!/", hits, null, depth + 1); }
                    catch (Exception) {
                        if (Archive.IsMatch(e.FullName))
                            hits.Add(new[] { "2", name, "nested-archive", name + " -> nested archive could not be opened", "" });
                    }
                } else if (Native.IsMatch(e.FullName) || IsNativeMagic(b)) {
                    string nh = Sha256(b);
                    foreach (string p in ScanNativeBytes(b, true)) {
                        hits.Add(new[] { "1", name, p, name + " -> embedded native/script contains '" + p + "'", nh });
                    }
                    hits.Add(new[] { "2", name, "native", name + " -> embedded native binary / script", nh });
                } else if (e.FullName.EndsWith(".lua", StringComparison.OrdinalIgnoreCase) || e.FullName.EndsWith(".lbc", StringComparison.OrdinalIgnoreCase) || IsLuaBytecode(b)) {
                    ScanLuaBytes(b, name, hits);
                }
            }
        }
    }

    public static void ScanArchive(Stream stream, string prefix, List<string[]> hits, List<string> classHashes) {
        ScanArchive(stream, prefix, hits, classHashes, 0);
    }

    // Parallel JAR scanning (returns per-JAR [hits, classHashes, errorMsg])
    public static Dictionary<string, object[]> ScanJarsParallel(string[] paths, bool[] needClassHashes) {
        var map = new ConcurrentDictionary<string, object[]>(StringComparer.OrdinalIgnoreCase);
        Parallel.For(0, paths.Length, delegate(int i) {
            string p = paths[i];
            var hits = new List<string[]>();
            List<string> ch = needClassHashes[i] ? new List<string>() : null;
            try {
                using (var fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20)) {
                    ScanArchive(fs, "", hits, ch, 0);
                }
                map[p] = new object[] { hits, ch, null };
            } catch (Exception ex) {
                map[p] = new object[] { null, null, ex.Message };
            }
        });
        return new Dictionary<string, object[]>(map, StringComparer.OrdinalIgnoreCase);
    }
}

'@ -ReferencedAssemblies ([System.IO.Compression.ZipArchive].Assembly.Location)

# 2. Visual Progress Bar Helper
function Show-ModProgressBar($current, $total, $title) {
    if ($total -le 0) { return }
    $barLength = 26
    $pct = [math]::Min(100, [math]::Max(0, [math]::Round(($current / $total) * 100)))
    $filled = [int][math]::Round(($current / $total) * $barLength)
    $empty = [int]($barLength - $filled)
    $bar = ("=" * $filled) + ("-" * $empty)
    
    $cleanTitle = if ($title.Length -gt 32) { $title.Substring(0, 29) + "..." } else { $title.PadRight(32) }
    Write-Host -NoNewline ("`r  [$bar] $pct% ($current/$total) $cleanTitle")
}

function Clear-ModProgressBar() {
    Write-Host -NoNewline ("`r" + (" " * 80) + "`r")
}

# 3. Multi-Target Path Discovery (Workshop, Main Game Root, GOG, and Local User Mods)
$targets = @{
    Workshop = [System.Collections.Generic.List[string]]::new()
    GameRoot = [System.Collections.Generic.List[string]]::new()
    UserMods = [System.Collections.Generic.List[string]]::new()
}

# 3.1. Portable Execution Check (Running directly inside a PZ installation directory)
$currentDir = (Get-Location).Path
if ((Test-Path "$currentDir\projectzomboid.jar") -or (Test-Path "$currentDir\ProjectZomboid64.exe")) {
    if (-not $targets.GameRoot.Contains($currentDir)) { $targets.GameRoot.Add($currentDir) }
}

# 3.2. Steam Multi-Drive Library Auto-Discovery
$steamPath = (Get-ItemProperty -Path "HKCU:\Software\Valve\Steam" -ErrorAction SilentlyContinue).SteamPath
if (-not $steamPath) {
    $steamPath = (Get-ItemProperty -Path "HKLM:\SOFTWARE\WOW6432Node\Valve\Steam" -ErrorAction SilentlyContinue).InstallPath
}
if (-not $steamPath) {
    $steamPath = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Valve\Steam" -ErrorAction SilentlyContinue).InstallPath
}

$libraryRoots = [System.Collections.Generic.List[string]]::new()
if ($steamPath) {
    $steamPath = $steamPath.Replace('/', '\')
    $vdf = "$steamPath\steamapps\libraryfolders.vdf"
    if (Test-Path $vdf) {
        $content = Get-Content $vdf -Raw
        $matches = [regex]::Matches($content, '\"path\"\s+\"([^\"]+)\"')
        foreach ($m in $matches) {
            $libraryRoots.Add($m.Groups[1].Value.Replace('\\', '\'))
        }
    }
}

if ($libraryRoots.Count -eq 0) {
    $libraryRoots.AddRange(@(
        "C:\Program Files (x86)\Steam",
        "D:\SteamLibrary",
        "E:\SteamLibrary"
    ))
}

foreach ($lib in $libraryRoots) {
    $ws = "$lib\steamapps\workshop\content\108600"
    if (Test-Path $ws) { if (-not $targets.Workshop.Contains($ws)) { $targets.Workshop.Add($ws) } }
    
    $gm = "$lib\steamapps\common\ProjectZomboid"
    if (Test-Path $gm) { if (-not $targets.GameRoot.Contains($gm)) { $targets.GameRoot.Add($gm) } }
}

# 3.3. GOG Galaxy Registry & Standalone Auto-Discovery
$gogRegs = @(
    "HKLM:\SOFTWARE\GOG.com\Games\*",
    "HKLM:\SOFTWARE\WOW6432Node\GOG.com\Games\*"
)
foreach ($reg in $gogRegs) {
    Get-ItemProperty -Path $reg -ErrorAction SilentlyContinue | ForEach-Object {
        $p = $_.PATH
        if (-not $p) { $p = $_.gamePath }
        if (-not $p) { $p = $_.InstallDir }
        if ($p -and (Test-Path $p)) {
            if ((Test-Path "$p\projectzomboid.jar") -or (Test-Path "$p\ProjectZomboid64.exe")) {
                if (-not $targets.GameRoot.Contains($p)) { $targets.GameRoot.Add($p) }
            }
        }
    }
}

$commonGogPaths = @(
    "C:\GOG Games\Project Zomboid",
    "D:\GOG Games\Project Zomboid",
    "E:\GOG Games\Project Zomboid",
    "C:\Program Files (x86)\GOG Galaxy\Games\Project Zomboid",
    "D:\GOG Galaxy\Games\Project Zomboid",
    "E:\GOG Galaxy\Games\Project Zomboid",
    "C:\Games\Project Zomboid",
    "D:\Games\Project Zomboid"
)
foreach ($p in $commonGogPaths) {
    if (Test-Path $p) {
        if ((Test-Path "$p\projectzomboid.jar") -or (Test-Path "$p\ProjectZomboid64.exe")) {
            if (-not $targets.GameRoot.Contains($p)) { $targets.GameRoot.Add($p) }
        }
    }
}

# 3.4. Local User Mods (%USERPROFILE%\Zomboid\mods)
$um = "$env:USERPROFILE\Zomboid\mods"
if (Test-Path $um) { if (-not $targets.UserMods.Contains($um)) { $targets.UserMods.Add($um) } }

# 3.5. In-Game Directory Mods (<GameRoot>\mods)
foreach ($gm in $targets.GameRoot) {
    $gmMods = "$gm\mods"
    if ((Test-Path $gmMods) -and (-not $targets.UserMods.Contains($gmMods))) {
        $targets.UserMods.Add($gmMods)
    }
}

# 3.6. Interactive Fallback Prompt if Nothing Discovered (GOG / Non-Steam / Custom Drive)
if ($targets.Workshop.Count -eq 0 -and $targets.GameRoot.Count -eq 0) {
    Write-Host "`n[!] Could not automatically locate a Steam or GOG installation of Project Zomboid." -ForegroundColor Yellow
    Write-Host "    You can manually specify your Project Zomboid directory (GOG, standalone, or custom drive)." -ForegroundColor Cyan
    Write-Host ""
    $fallbackInput = Read-Host "Enter path to Project Zomboid directory (or drag folder here, or [Q] to quit)"
    if ($fallbackInput -match "^[Qq]" -or [string]::IsNullOrWhiteSpace($fallbackInput)) {
        Write-Host "`nScan cancelled." -ForegroundColor Yellow
        return
    }
    $cleanPath = $fallbackInput.Trim().Trim('"').Trim("'")
    if (Test-Path $cleanPath) {
        $targets.GameRoot.Add($cleanPath)
        $gmMods = "$cleanPath\mods"
        if (Test-Path $gmMods) { $targets.UserMods.Add($gmMods) }
        Write-Host "  [+] Added Custom Game Directory: $cleanPath" -ForegroundColor Green
    } else {
        Write-Host "`n[!] Directory not found: $cleanPath" -ForegroundColor Red
        return
    }
}

# 4. Stock Engine Files & Whitelist Rules
$stockPzDlls = @(
    "bink2w64.dll", "bink64.dll", "fmod.dll", "fmodintegration64.dll", "fmodintegration32.dll",
    "fmodstudio.dll", "fmod32.dll", "imgui-java64.dll", "jassimp64.dll", "jnidispatch.dll",
    "Lighting64.dll", "Lighting32.dll", "PZBullet64.dll", "PZBullet32.dll", "PZClipper64.dll",
    "PZClipper32.dll", "PZPathFind64.dll", "PZPathFind32.dll", "PZPopMan64.dll", "PZPopMan32.dll",
    "RakNet64.dll", "RakNet32.dll", "steam_api64.dll", "steam_api.dll", "ZNetJNI64.dll",
    "ZNetJNI32.dll", "ZNetNoSteam64.dll", "ZNetNoSteam32.dll"
)
$stockPzJars = @("projectzomboid.jar")
$stockPzExes = @(
    "ProjectZomboid64.exe", "ProjectZomboid32.exe", "ProjectZomboid64ShowConsole.exe"
)
$stockPzScripts = @(
    "ProjectZomboid64.bat", "ProjectZomboid32.bat", "ProjectZomboid64ShowConsole.bat",
    "ProjectZomboidOpenGLDebug64.bat", "ProjectZomboidOpenGLDebug32.bat", "ProjectZomboidServer.bat"
)
$whitelistedAgents = @("-agentlib:zbNative", "-agentlib:pz3dLoader", "-agentlib:pzo_native64", "-javaagent:pzopt/agent/pzopt-agent.jar")
$scriptPath = $PSCommandPath
$selfPath = if ($env:PZMG_SELF) { $env:PZMG_SELF } else { $scriptPath }

# Trust is scoped to the Steam Workshop item a file comes from. Steam assigns these IDs, so a malicious mod
# cannot claim another mod's ID the way it can copy a folder name, file name or class name.
$wsZombieBuddy = "ws:3619862853,ws:3807686870"
$wsPZ3D        = "ws:3807334881"
$wsPzOpt       = "ws:3805285544"
$wsViewpoint   = "ws:3809306528"
$wsRichPres    = "ws:3785376350"
$wsCarPhysics  = "ws:3796880595"
$wsViewpointTW = "ws:3813908957"
$wsViewpointTV = "ws:3821610732"
$wsDeadWorks   = "ws:3825724093"
$wsGridRV      = "ws:3820158673"
$wsIsometricNoMore = "ws:3819166046"
$wsLivingNPC   = "ws:3820700754"
$wsBanditsW1   = "ws:3403180543"
$wsVPIsometric = "ws:3842962628"
$wsBetterCarPhysics = "ws:2909035179"
$wsLastOnesStanding = "ws:3830310103"
$wsALifeAICommander = "ws:3850347827"
$wsALifeVoices      = "ws:3825569951"

# Native binaries expected inside one Workshop item (or as a byte-identical copy of it in the game folder)
$knownNativeFrameworks = @{
    "pz3dLoader.dll"        = @($wsPZ3D, "PZ3D 3D Camera Engine Hook (Native C++ Binary)")
    "zbNative.dll"          = @($wsZombieBuddy, "ZombieBuddy Build 42 Native Hook Agent")
    "pzo_native64.dll"      = @("pzo", "PZO Engine Optimizer Build 42 AVX2 Native Hook Agent")
    "libpzo_native64.so"    = @("pzo", "PZO Engine Optimizer Build 42 AVX2 Native Hook Agent")
    "libpzo_native64.dylib" = @("pzo", "PZO Engine Optimizer Build 42 AVX2 Native Hook Agent")
}
$knownFrameworksFound = [System.Collections.Generic.List[string]]::new()

# Install manifests ("relative/path sha256" per line) that mods write into the game folder for their class overrides
$installManifests = @{ "pzopt-installed.txt" = $wsPzOpt }

# Workshop mods that legitimately install loose .class overrides into the game folder without a manifest file
$manualClassOverrideScopes = @{
    $wsBetterCarPhysics = "Better Car Physics"
}

$knownDevScripts = @(
    "$wsCarPhysics|build.ps1",
    "$wsCarPhysics|test.ps1",
    "$wsPzOpt|install.ps1",
    "$wsPzOpt|install.sh",
    "$wsPzOpt|install.bash",
    "$wsPzOpt|pzopt-launch.cmd",
    "$wsPzOpt|Uninstall-PZ-Optimization.cmd",
    "$wsPzOpt|Uninstall-PZ-Optimization.bat",
    "$wsPzOpt|uninstall.sh",
    "$wsPzOpt|uninstall-pz-optimization.bash",
    "$wsViewpointTW|build.ps1",
    "$wsLivingNPC|Start-Player2Chat-Release.cmd",
    "$wsLivingNPC|Stop-Player2Chat-Release.cmd",
    "$wsLivingNPC|Start-Player2Bridge.ps1",
    "$wsLivingNPC|Stop-Player2Bridge.ps1",
    "$wsBanditsW1|script.ps1",
    "$wsBanditsW1|makesoundfile.ps1",
    "$wsBanditsW1|makesoundtable.ps1",
    "$wsLastOnesStanding|LOS_Voice.ps1",
    "$wsALifeAICommander|Start-AI-Bridge.cmd",
    "$wsALifeAICommander|Start-AI-Bridge.ps1"
)

function Test-InScope($scope, $scopeList) {
    return ($scope -and (($scopeList -split ',') -contains $scope))
}

function Test-IsKnownDevScript($scope, $fileName) {
    foreach ($rule in $knownDevScripts) {
        $parts = $rule.Split('|')
        if ((Test-InScope $scope $parts[0]) -and $fileName -like $parts[1]) { return $true }
    }
    return $false
}

# Tier 1: matched against string literals in the class
$tier1Patterns = @(
    "discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org", "pastebin.com/raw",
    "iplogger", "grabify", "cmd.exe", "powershell.exe",
    "wscript.exe", "cscript.exe", "certutil", "bitsadmin",
    "curl.exe", "\AppData\Roaming\discord", "\AppData\Local\Google\Chrome", "\AppData\Roaming\Mozilla",
    "Start Menu\Programs\Startup", "/bin/bash -i", "/bin/sh -i", "nc -e",
    "/dev/tcp/", ".config/discord", ".mozilla/firefox", ".config/google-chrome",
    "AppData/Roaming/discord", "AppData/Local/Google/Chrome", "AppData/Roaming/Mozilla",
    "AppData\Roaming\discord", "AppData\Local\Google\Chrome", "AppData\Roaming\Mozilla", "discord/Local Storage/leveldb",
    "discordcanary", "discordptb", "Google/Chrome/User Data", "Microsoft/Edge/User Data",
    "BraveSoftware/Brave-Browser", "Opera Software/Opera Stable", "Local Extension Settings", "Chrome/User Data",
    "Edge/User Data", "Brave-Browser/User Data", "Vivaldi/User Data", "Firefox/Profiles",
    "Thunderbird/Profiles", "Network/Cookies", "Network\Cookies", "Login Data",
    "Local State", "encrypted_key", "cookies.sqlite", "key4.db",
    "logins.json", "cert9.db", "formhistory.sqlite", "config/loginusers.vdf",
    "config/config.vdf", "steam/ssfn", "Steam\ssfn", "wallet.dat",
    "Electrum/wallets", "Exodus/exodus.wallet", "Atomic/Local Storage", "nkbihfbeogaeaoehlefnkodbefgpgknn",
    "nault/Local Storage", "nault\Local Storage", "Nano/wallets.ldb", "Nano\wallets.ldb",
    "bfnaelmomeimhlpmgjnjophhpkkoljpa", "Telegram Desktop/tdata", "Telegram Desktop\tdata", ".kdbx",
    ".ssh/id_rsa", ".ssh/id_ed25519", ".aws/credentials", ".kube/config",
    ".docker/config.json", ".npmrc", ".pypirc", ".git-credentials",
    "Microsoft/Credentials", "Microsoft\Credentials", "lsass.exe", "ntds.dit",
    "pwsh.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe",
    "schtasks.exe", "vssadmin.exe", "wmic.exe", "certutil.exe",
    "bitsadmin.exe", "installutil.exe", "msbuild.exe", "forfiles.exe",
    "cmstp.exe", "msiexec.exe", "hh.exe", "odbcconf.exe",
    "powershell -enc", "powershell -e ", "powershell -w hidden", "-windowstyle hidden",
    "frombase64string", "downloadstring", "downloadfile", "invoke-webrequest",
    "invoke-expression", "curl -fssl", "wget -q", "python -c",
    "python3 -c", "node -e", "CurrentVersion\Run", "CurrentVersion/Run",
    "CurrentVersion\RunOnce", "CurrentVersion/RunOnce", "Policies\Explorer\Run", "Policies/Explorer/Run",
    "Start Menu/Programs/Startup", "Add-MpPreference", "Set-MpPreference", "DisableRealtimeMonitoring",
    "ExclusionPath", "vssadmin delete", "wbadmin delete", "bcdedit /set",
    "recoveryenabled no", "wevtutil cl", "crontab -", "LaunchAgents",
    "LaunchDaemons", "systemd/user", "LD_PRELOAD", "canary.discord.com/api/webhooks",
    "ptb.discord.com/api/webhooks", "webhook.site", "pipedream.net", "requestbin",
    "transfer.sh/", "catbox.moe", "gofile.io", "0x0.st",
    "paste.ee/r/", "hastebin.com/raw", "rentry.co/raw", "dpaste.com",
    "ghostbin", "anonfiles", "pixeldrain.com/api", "file.io/",
    "temp.sh/", "litterbox.catbox.moe", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "localtunnel.me", "serveo.net", "oastify.com",
    "burpcollaborator.net", "interact.sh", "beeceptor.com"
)

$tier1UtfPatterns = @(
    "discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org", "pastebin.com/raw",
    "iplogger", "grabify", "canary.discord.com/api/webhooks", "ptb.discord.com/api/webhooks",
    "webhook.site", "pipedream.net", "requestbin", "transfer.sh/",
    "catbox.moe", "gofile.io", "0x0.st", "paste.ee/r/",
    "hastebin.com/raw", "rentry.co/raw", "dpaste.com", "ghostbin",
    "anonfiles", "pixeldrain.com/api", "litterbox.catbox.moe", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "localtunnel.me", "serveo.net",
    "oastify.com", "burpcollaborator.net", "interact.sh", "beeceptor.com"
)

$tier2Refs = @(
    "com/sun/jna/Function.getFunction", "com/sun/jna/Native.load", "com/sun/jna/Native.loadLibrary", "com/sun/jna/NativeLibrary.getInstance",
    "com/sun/tools/attach/VirtualMachine.attach", "java/awt/Desktop.browse", "java/awt/Desktop.edit", "java/awt/Desktop.open",
    "java/awt/Robot.createScreenCapture", "java/awt/Toolkit.getSystemClipboard", "java/lang/ProcessBuilder.start", "java/lang/Runtime.exec",
    "java/lang/Runtime.load", "java/lang/Runtime.loadLibrary", "java/lang/System.load", "java/lang/System.loadLibrary",
    "java/lang/foreign/Linker.nativeLinker", "java/lang/foreign/SymbolLookup.libraryLookup", "java/lang/instrument/Instrumentation.redefineClasses", "java/lang/instrument/Instrumentation.retransformClasses",
    "java/lang/invoke/MethodHandles`$Lookup.defineClass", "java/lang/invoke/MethodHandles`$Lookup.defineHiddenClassWithClassData", "java/net/DatagramSocket.<init>", "java/net/HttpURLConnection.getInputStream",
    "java/net/HttpURLConnection.getOutputStream", "java/net/HttpURLConnection.getResponseCode", "java/net/ServerSocket.<init>", "java/net/Socket.<init>",
    "java/net/URL.getContent", "java/net/URL.openConnection", "java/net/URL.openStream", "java/net/URLClassLoader.<init>",
    "java/net/URLClassLoader.newInstance", "java/net/URLConnection.getInputStream", "java/net/URLConnection.getOutputStream", "java/net/http/HttpClient.send",
    "java/net/http/HttpClient.sendAsync", "java/nio/channels/AsynchronousSocketChannel.open", "java/nio/channels/DatagramChannel.open", "java/nio/channels/SocketChannel.open",
    "java/rmi/Naming.lookup", "java/rmi/registry/LocateRegistry.getRegistry", "javax/crypto/Cipher.init", "javax/naming/InitialContext.lookup",
    "javax/net/SocketFactory.createSocket", "javax/net/ssl/HttpsURLConnection.getInputStream", "javax/net/ssl/HttpsURLConnection.getOutputStream", "javax/net/ssl/SSLSocketFactory.createSocket",
    "javax/script/ScriptEngine.eval", "javax/script/ScriptEngineManager.getEngineByName", "javax/tools/ToolProvider.getSystemJavaCompiler", "okhttp3/OkHttpClient.newCall",
    "org/javacord/api/DiscordApiBuilder.<init>", "org/javacord/api/WebhookBuilder.<init>", "org/lwjgl/system/Library.loadNative"
)

$tier2Names = @(
    "com/sun/jna/platform/win32/Advapi32Util", "defineClass", "defineHiddenClass", "defineHiddenClassWithClassData",
    "java.awt.Robot", "java.lang.ProcessBuilder", "java.lang.Runtime", "jdk/internal/misc/Unsafe",
    "sun/misc/Unsafe"
)

$nativeDangerApis = @(
    "URLDownloadToFile", "URLDownloadToCacheFile", "WinHttpOpen", "WinHttpConnect",
    "WinHttpSendRequest", "InternetOpenUrl", "HttpSendRequest", "CryptUnprotectData",
    "NCryptDecrypt", "LsaRetrievePrivateData", "VirtualAllocEx", "WriteProcessMemory",
    "CreateRemoteThread", "NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx",
    "QueueUserAPC", "MiniDumpWriteDump", "CreateServiceA", "CreateServiceW",
    "RegSetValueEx", "ShellExecuteA", "ShellExecuteW", "ShellExecuteEx",
    "WinExec"
)

$luaTier1Patterns = @(
    "discord.com/api/webhooks", "discordapp.com/api/webhooks", "canary.discord.com/api/webhooks", "ptb.discord.com/api/webhooks",
    "api.telegram.org", "pastebin.com/raw", "iplogger", "grabify",
    "webhook.site", "pipedream.net", "requestbin", "transfer.sh/",
    "catbox.moe", "gofile.io", "0x0.st", "paste.ee/r/",
    "hastebin.com/raw", "rentry.co/raw", "dpaste.com", "ghostbin",
    "anonfiles", "pixeldrain.com/api", "file.io/", "temp.sh/",
    "litterbox.catbox.moe", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "localtunnel.me", "serveo.net", "oastify.com", "burpcollaborator.net",
    "interact.sh", "beeceptor.com", "powershell.exe", "cmd.exe",
    "pwsh.exe", "certutil", "bitsadmin", "curl.exe",
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "schtasks.exe",
    "AppData/Roaming/discord", "AppData\Roaming\discord", "Login Data", "wallet.dat",
    ".ssh/id_rsa", "os.execute", "io.popen", "package.loadlib",
    "loadstring(", "string.dump", "debug.getregistry", "debug.sethook",
    "ffi.cdef", "ffi.load", "socket.http", "ssl.https",
    "frombase64string", "invoke-expression", "downloadstring", "Add-MpPreference"
)

[PzmgClassFile]::InitMatchers($tier1Patterns, $tier1UtfPatterns, $tier2Refs, $tier2Names, $nativeDangerApis, $luaTier1Patterns)

$scopedWhitelist = @(
    "engine|org/javacord/*|discord.com/api/webhooks",
    "engine|windows/*/org/lwjgl/tinyfd/lwjgl_tinyfd.dll|*.exe",
    "engine|windows/*/org/lwjgl/lwjgl.dll|CryptUnprotectData",
    "engine|oshi/software/os/mac/MacOperatingSystem.class|LaunchAgents",
    "engine|oshi/software/os/mac/MacOperatingSystem.class|LaunchDaemons",
    "$wsZombieBuddy|net/bytebuddy/*|*",
    "$wsZombieBuddy|io/github/classgraph/*|*",
    "$wsZombieBuddy|nonapi/io/github/classgraph/*|*",
    "$wsZombieBuddy|zb/org/bouncycastle/*|*",
    "$wsZombieBuddy|win32-x86*/attach_hotspot_windows.dll|native",
    "$wsZombieBuddy|win32-x86*/attach_hotspot_windows.dll|VirtualAllocEx",
    "$wsZombieBuddy|win32-x86*/attach_hotspot_windows.dll|WriteProcessMemory",
    "$wsZombieBuddy|me/zed_0xff/zombie_buddy/frontend/SwingModApprovalFrontend.class|java/lang/ProcessBuilder.start",
    "$wsZombieBuddy|me/zed_0xff/zombie_buddy/*|java/net/http/HttpClient.send*",
    "$wsZombieBuddy|me/zed_0xff/zombie_buddy/PatchTransformer.class|defineClass",
    "$wsZombieBuddy|me/zed_0xff/zombie_buddy/PatchTransformer.class|java/lang/instrument/Instrumentation.redefineClasses",
    "$wsZombieBuddy|me/zed_0xff/zombie_buddy/PatchEngine.class|java/lang/instrument/Instrumentation.retransformClasses",
    "$wsZombieBuddy|me/zed_0xff/zombie_buddy/WatchesAPI.class|java/lang/instrument/Instrumentation.retransformClasses",
    "$wsZombieBuddy|me/zed_0xff/zombie_buddy/frontend/SwingApprovalMain.class|java/awt/Desktop.browse",
    "$wsViewpoint|viewpoint/platform/GpuBusy.class|java/lang/ProcessBuilder.start",
    "$wsViewpoint|viewpoint/platform/Collector.class|java/lang/ProcessBuilder.start",
    "$wsViewpoint|viewpoint/upscale/NativeDownload.class|java/net/URL.openConnection",
    "$wsViewpoint|viewpoint/platform/Download*.class|java/net/URL.openConnection",
    "$wsViewpoint|viewpoint/platform/Download*.class|java/net/HttpURLConnection.getInputStream",
    "$wsViewpoint|viewpoint/platform/Download*.class|java/net/HttpURLConnection.getResponseCode",
    "$wsViewpoint|viewpoint/platform/HotReload.class|java/lang/instrument/Instrumentation.redefineClasses",
    "$wsViewpoint|viewpoint/upscale/Natives.class|org/lwjgl/system/Library.loadNative",
    "$wsViewpoint|org/lwjgl/vulkan/VK.class|org/lwjgl/system/Library.loadNative",
    "$wsViewpoint|viewpoint/platform/WindowsCounters.class|org/lwjgl/system/Library.loadNative",
    "$wsViewpoint|viewpoint/platform/WindowsMemory.class|org/lwjgl/system/Library.loadNative",
    "$wsViewpoint|viewpoint/sound/Fmod.class|org/lwjgl/system/Library.loadNative",
    "$wsViewpoint|viewpoint/sound/SteamAudio.class|org/lwjgl/system/Library.loadNative",
    "$wsViewpoint|viewpoint/addons/*|defineClass",
    "$wsViewpoint|viewpoint/addons/*|defineHiddenClass",
    "$wsViewpoint|viewpoint/addons/*|defineHiddenClassWithClassData",
    "$wsViewpoint|viewpoint/addons/*|java/lang/invoke/MethodHandles`$Lookup.defineClass",
    "$wsViewpoint|viewpoint/addons/patch/Installer.class|java/lang/instrument/Instrumentation.retransformClasses",
    "$wsViewpointTV|*com/viewpoint/tv/TVEngineLauncher.class|java/lang/ProcessBuilder.start",
    "$wsViewpointTV|*com/viewpoint/tv/TVManager.class|java/lang/ProcessBuilder.start",
    "$wsViewpointTV|*com/viewpoint/tv/TVManager.class|java/net/URL.openConnection",
    "$wsViewpointTV|*com/viewpoint/tv/TVManager.class|java/net/HttpURLConnection.getInputStream",
    "$wsViewpointTV|*com/viewpoint/tv/TVManager.class|java/net/HttpURLConnection.getResponseCode",
    "$wsViewpointTV|*com/viewpoint/tv/TVLocalVideos.class|powershell.exe",
    "$wsViewpointTV|*com/viewpoint/tv/TVLocalVideos.class|java/lang/ProcessBuilder.start",
    "$wsViewpointTV|*com/viewpoint/tv/TVLocalVideos.class|LD_PRELOAD",
    "$wsViewpointTV|*tv_engine.bin|native",
    "$wsViewpointTV|*yt-dlp.bin|native",
    "$wsViewpointTV|*ffmpeg.bin|native",
    "$wsViewpointTV|*ffmpeg.bin|.ssh/id_ed25519",
    "$wsViewpointTV|*ffmpeg.bin|.ssh/id_rsa",
    "$wsRichPres|*LinuxIPC*|java/net/Socket.<init>",
    "$wsRichPres|*IPCClient*|java/net/Socket.<init>",
    "$wsPZ3D|*CompatibilityCheck*|java/net/URLClassLoader.<init>",
    "$wsPZ3D|*SelfUpdater*|java/lang/ProcessBuilder.start",
    "$wsPZ3D|*AgentBuilder*|java/net/URLClassLoader.<init>",
    "$wsPZ3D|*ClassFileLocator*|java/net/URLClassLoader.<init>",
    "$wsPZ3D|*net/bytebuddy/*|*",
    "$wsPzOpt|*pzopt/Restart.class|powershell.exe",
    "$wsPzOpt|*pzopt/Uninstall.class|powershell.exe",
    "$wsPzOpt|*pzopt/Uninstall.class|LD_PRELOAD",
    "$wsPzOpt|*pzopt/PadLog.class|LD_PRELOAD",
    "$wsPzOpt|*pzopt/Restart.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*pzopt/Uninstall.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*pzopt/SoundProbe.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*zombie/GameWindow.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*pzopt/Updater.class|java/net/http/HttpClient.send*",
    "$wsPzOpt|*pzopt/UpdateDelta*.class|java/net/http/HttpClient.send*",
    "$wsPzOpt|*pzopt/Overrides.class|java/net/URL.openStream",
    "$wsPzOpt|*gameStates/MainScreenState.class|java/lang/Runtime.exec",
    "$wsPzOpt|*pzopt/BenchResults.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*pzopt/BenchSystem.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*pzopt/BenchPower.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*pzoptagent/Agent.class|java/lang/invoke/MethodHandles`$Lookup.defineClass",
    "$wsPzOpt|*pzoptagent/Agent.class|defineClass",
    "$wsPzOpt|*pzoptagent/Settings.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzoptagent/Settings.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/LuaJavaFast.class|java/lang/invoke/MethodHandles`$Lookup.defineHiddenClassWithClassData",
    "$wsPzOpt|*pzopt/LuaJavaFast.class|defineHiddenClassWithClassData",
    "$wsPzOpt|*pzopt/LuaJitCompiler.class|java/lang/invoke/MethodHandles`$Lookup.defineHiddenClassWithClassData",
    "$wsPzOpt|*pzopt/LuaJitCompiler.class|defineHiddenClassWithClassData",
    "$wsPzOpt|*pzopt/AudioLimiter.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/AudioLimiter.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/BenchGpu.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/BenchGpu.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/BenchPower.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/BenchPower.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/CorePlacement.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/Dlss.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/Dlss.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/FmodCore.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/FmodCore.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/GpuBoost.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/GpuBoost.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/GpuPstate.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/HdrMac.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/HdrMac.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/HdrWayland.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/HdrWayland.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/HdrWin.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/HdrWin.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/MacPresent.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/MacPresent.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/NativeLos.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/NativeLos.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/Pacing.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/Power.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/Power.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/SoundProbe.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/SoundProbe.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/ThreadNice.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/TimerSlack.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/UpscalerDeps.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/UserOptions.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/UserOptions.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/Vrr.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/Vrr.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*pzopt/overrides/zombie/GameWindow.class|java/lang/System.loadLibrary",
    "$wsPzOpt|*pzopt/overrides/zombie/popman/ZombiePopulationManager.class|java/lang/System.loadLibrary",
    "$wsPzOpt|*pzopt/overrides/zombie/pathfind/nativeCode/PathfindNative.class|java/lang/System.loadLibrary",
    "$wsPzOpt|*pzopt/overrides/zombie/iso/LightingJNI.class|java/lang/System.loadLibrary",
    "$wsPzOpt|*pzopt/overrides/zombie/network/CoopMaster.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*pzopt/overrides/zombie/network/GameClient.class|java/lang/ProcessBuilder.start",
    "$wsPzOpt|*pzopt/overrides/org/lwjglx/opengl/Display.class|java/lang/foreign/Linker.nativeLinker",
    "$wsPzOpt|*pzopt/overrides/org/lwjglx/opengl/Display.class|java/lang/foreign/SymbolLookup.libraryLookup",
    "$wsPzOpt|*Uninstall-PZ-Optimization.cmd|native",
    "$wsPzOpt|*install.ps1|native",
    "$wsPzOpt|*install.ps1|invoke-expression",
    "$wsPzOpt|*install.ps1|invoke-webrequest",
    "$wsPzOpt|*install.bash|curl -fssl",
    "$wsPzOpt|*install.bash|python3 -c",
    "$wsPzOpt|*uninstall-pz-optimization.bash|curl -fssl",
    "$wsDeadWorks|*deadworks/vehicles/Launcher.class|java/lang/ProcessBuilder.start",
    "$wsGridRV|*gridrv/HostLauncher.class|java/lang/ProcessBuilder.start",
    "$wsIsometricNoMore|inm/NativeMenuSafety.class|java/lang/instrument/Instrumentation.retransformClasses",
    "$wsVPIsometric|vpiso/Main.class|java/net/URL.openConnection",
    "$wsVPIsometric|vpiso/Main.class|java/net/URL.openStream",
    "$wsLivingNPC|*lnpc/childvisual/HostLaunch.class|java/lang/ProcessBuilder.start",
    "$wsLivingNPC|*lnpc/childvisual/HostLaunch.class|java/lang/instrument/Instrumentation.retransformClasses",
    "$wsLivingNPC|*lnpc/childvisual/CompanionFearPatch.class|java/lang/instrument/Instrumentation.retransformClasses",
    "$wsLastOnesStanding|*lastonesstanding/zb/Speak.class|powershell.exe",
    "$wsLastOnesStanding|*lastonesstanding/zb/Speak.class|java/lang/ProcessBuilder.start",
    "$wsLastOnesStanding|*lastonesstanding/zb/Listen.class|com/sun/jna/Native.load",
    "$wsLastOnesStanding|*win32-x86-64/libvosk.dll|native",
    "$wsLastOnesStanding|*win32-x86-64/libstdc++-6.dll|native",
    "$wsLastOnesStanding|*win32-x86-64/libgcc_s_seh-1.dll|native",
    "$wsLastOnesStanding|*win32-x86-64/libwinpthread-1.dll|native",
    "$wsALifeVoices|*alifevoices/Providers.class|java/net/http/HttpClient.sendAsync",
    "$wsALifeVoices|*alifevoices/Tts`$VoiceStudio.class|java/net/http/HttpClient.sendAsync",
    "pzo|*com/pzoptimizer/UpdateDialog.class|powershell.exe",
    "pzo|*com/pzoptimizer/UpdateDialog.class|java/lang/ProcessBuilder.start",
    "pzo|*com/pzoptimizer/UpdateDialog.class|java/net/URL.openConnection",
    "pzo|*com/pzoptimizer/UpdateChecker.class|java/net/URL.openConnection",
    "pzo|*com/pzoptimizer/RemoteCompatList.class|java/net/URL.openConnection",
    "pzo|*com/pzoptimizer/CrashWindow.class|powershell.exe",
    "pzo|*com/pzoptimizer/GpuPreference.class|java/lang/ProcessBuilder.start",
    "pzo|*com/pzoptimizer/ReportBundle.class|java/lang/ProcessBuilder.start",
    "pzo|*com/pzoptimizer/WindowsCrashEvents.class|java/lang/ProcessBuilder.start",
    "pzo|*com/pzoptimizer/JavaModLoader.class|java/net/URLClassLoader.<init>",
    "pzo|*com/pzoptimizer/PZOEngineBridge.class|java/lang/Runtime.exec",
    "pzo|*com/pzoptimizer/PZOEntrypoint.class|java/lang/Runtime.exec",
    "pzo|*com/pzoptimizer/PZOEngineBridge.class|java/awt/Desktop.open",
    "pzo|*com/pzoptimizer/PZOEntrypoint.class|java/awt/Desktop.browse",
    "pzo|*com/pzoptimizer/PZONative.class|java/lang/System.load*",
    "pzo|*com/pzoptimizer/AgentSelfLoader.class|java/lang/System.load",
    "pzo|*com/pzoptimizer/server/LinuxSteamServerSanitizer.class|java/lang/System.load",
    "pzo|*com/pzoptimizer/WinApi.class|java/lang/foreign/Linker.nativeLinker",
    "pzo|*com/pzoptimizer/FastJavaCalls.class|defineHiddenClass",
    "pzo|*com/pzoptimizer/LuaJit.class|defineHiddenClass",
    "pzo|*com/pzoptimizer/PZOptimAgent.class|java/lang/instrument/Instrumentation.retransformClasses",
    "pzo|*com/pzoptimizer/LateRetransform.class|java/lang/instrument/Instrumentation.retransformClasses",
    "pzo|*com/pzoptimizer/MissedClasses.class|java/lang/instrument/Instrumentation.retransformClasses",
    "pzo|*com/pzoptimizer/ServerSaveRepair.class|java/lang/instrument/Instrumentation.retransformClasses",
    "pzo|*com/pzoptimizer/*.class|sun/misc/Unsafe"
)

function Test-IsWhitelisted($scope, $entryPath, $pattern, [switch]$Tier1) {
    if (-not $scope) { return $false }
    foreach ($rule in $scopedWhitelist) {
        $parts = $rule.Split('|')
        if ($Tier1 -and $parts[2] -eq '*') { continue }
        if ((Test-InScope $scope $parts[0]) -and $entryPath -like $parts[1] -and $pattern -like $parts[2]) { return $true }
    }
    return $false
}

$stockPzPackages = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
@(
    "astar", "com", "de", "fmod", "generation", "gnu", "imgui", "io",
    "jassimp", "javax", "kotlin", "META-INF", "N3D", "okhttp3", "okio",
    "org", "oshi", "pl", "se", "tis", "windows", "macos", "linux", "zombie"
) | ForEach-Object { [void]$stockPzPackages.Add($_) }

# 4.1. Scopes: "ws:<WorkshopID>" for files inside a Workshop item, "engine" for projectzomboid.jar, otherwise
# inherited from a byte-identical Workshop file or a verified install-manifest entry. Unscoped files get no whitelist.
$workshopHashes = @{}   # sha256 -> scope of jars / native binaries inside Workshop items
$manifestFiles = @{}    # full path (lowercase) -> @(sha256, scope) from install manifests
$manifestHashes = @{}   # sha256 -> scope, for recognizing manifest files repackaged into a jar
$fileHashCache = @{}    # full path (lowercase) -> sha256 (per run, zero redundant hashing)

function Get-CachedFileHash($path) {
    $k = $path.ToLower()
    if ($fileHashCache.ContainsKey($k)) { return $fileHashCache[$k] }
    try {
        $h = [PzmgClassFile]::Sha256File($path)
        $fileHashCache[$k] = $h
        return $h
    } catch { return "" }
}

$rulesPayload = (@(
    "3.0.1",
    ($tier1Patterns -join ','),
    ($tier2Refs -join ','),
    ($tier2Names -join ','),
    ($nativeDangerApis -join ','),
    ($luaTier1Patterns -join ','),
    ($scopedWhitelist -join ','),
    ($knownDevScripts -join ',')
) -join '|')
$rulesFingerprint = [PzmgClassFile]::Sha256([System.Text.Encoding]::UTF8.GetBytes($rulesPayload)).Substring(0, 16)
$cleanCache = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$script:cleanCacheDirty = $false
$useScanCache = ($args -notcontains '--no-cache')

function Get-ScanCachePath() {
    $d = Join-Path $env:LOCALAPPDATA "PZ-ModGuard"
    return (Join-Path $d "pzmg_scan_cache.json")
}
function Load-ScanCache() {
    $script:cleanCache.Clear()
    $p = Get-ScanCachePath
    if (-not (Test-Path -LiteralPath $p)) { return }
    try {
        $obj = ConvertFrom-Json ([System.IO.File]::ReadAllText($p))
        if ($obj -and $obj.rules -eq $rulesFingerprint -and $obj.clean) {
            foreach ($k in $obj.clean) {
                if ($k -and "$k".Contains('|')) { [void]$script:cleanCache.Add("$k") }
            }
        }
    } catch {}
}
function Save-ScanCache() {
    if (-not $script:cleanCacheDirty) { return }
    try {
        $p = Get-ScanCachePath
        $dir = Split-Path $p
        if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
        $items = @($script:cleanCache | Sort-Object | Select-Object -Last 20000)
        $json = ConvertTo-Json -InputObject ([PSCustomObject]@{ rules = $rulesFingerprint; clean = $items }) -Depth 3 -Compress
        [System.IO.File]::WriteAllText($p, $json, (New-Object System.Text.UTF8Encoding $false))
    } catch {}
}
function Mark-CleanHash($scope, $sha) {
    if ($scope -and $sha -and $sha.Length -eq 64) {
        $k = "$scope|$sha"
        if (-not $script:cleanCache.Contains($k)) {
            [void]$script:cleanCache.Add($k)
            $script:cleanCacheDirty = $true
        }
    }
}

function Get-WorkshopScope($path) {
    $m = [regex]::Match($path, '\\workshop\\content\\108600\\(\d+)\\')
    if ($m.Success) { return "ws:$($m.Groups[1].Value)" }
    return ""
}

function Get-FileScope($path) {
    $s = Get-WorkshopScope $path
    if ($s) { return $s }
    $lp = $path.ToLower()
    if ($manifestFiles.ContainsKey($lp)) {
        $expectedSha, $mScope = $manifestFiles[$lp]
        $actualSha = Get-CachedFileHash $path
        if ($actualSha -and $actualSha.ToLower() -eq $expectedSha) { return $mScope }
        return ""
    }
    $leaf = Split-Path $path -Leaf
    $parentDir = Split-Path $path -Parent
    if ($leaf.ToLower() -in @("pzo_native64.dll", "libpzo_native64.so", "libpzo_native64.dylib", "pzoptimengine.jar")) {
        foreach ($gm in $targets.GameRoot) {
            if ([string]::Equals($parentDir.TrimEnd('\'), $gm.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { return "pzo" }
        }
    }
    $h = Get-CachedFileHash $path
    if ($workshopHashes.ContainsKey($h)) { return $workshopHashes[$h] }
    if ($manifestHashes.ContainsKey($h)) { return $manifestHashes[$h] }
    return ""
}

# 4.2. User Exceptions (Cryptographically Verified SHA-256 Custom Exceptions)
function Get-ExceptionsFilePath() {
    $scriptDir = if ($selfPath) { Split-Path $selfPath } else { (Get-Location).Path }
    $portablePath = Join-Path $scriptDir "pzmg_exceptions.json"
    if (Test-Path -LiteralPath $portablePath) { return $portablePath }
    $localDir = Join-Path $env:LOCALAPPDATA "PZ-ModGuard"
    if (-not (Test-Path -LiteralPath $localDir)) { [void](New-Item -ItemType Directory -Path $localDir -Force) }
    return (Join-Path $localDir "pzmg_exceptions.json")
}

$userExceptions = [System.Collections.Generic.List[object]]::new()
$userExceptionsLoadedCount = 0
$statsUserExceptions = 0
$promptWarnings = [System.Collections.Generic.List[object]]::new()

function Load-UserExceptions() {
    $script:userExceptions.Clear()
    $candidateFiles = @()
    $localPath = Join-Path $env:LOCALAPPDATA "PZ-ModGuard\pzmg_exceptions.json"
    if (Test-Path -LiteralPath $localPath) { $candidateFiles += $localPath }
    $scriptDir = if ($selfPath) { Split-Path $selfPath } else { (Get-Location).Path }
    $portablePath = Join-Path $scriptDir "pzmg_exceptions.json"
    if ((Test-Path -LiteralPath $portablePath) -and $portablePath -ne $localPath) { $candidateFiles += $portablePath }

    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $candidateFiles) {
        try {
            $content = [System.IO.File]::ReadAllText($f)
            $items = ConvertFrom-Json $content
            if ($items -is [System.Array] -or $items -is [System.Collections.IEnumerable]) {
                foreach ($it in $items) {
                    $key = "$($it.sha256)|$($it.entry)|$($it.pattern)"
                    if (-not $seen.Contains($key)) {
                        [void]$seen.Add($key)
                        $script:userExceptions.Add($it)
                    }
                }
            } elseif ($items) {
                $key = "$($items.sha256)|$($items.entry)|$($items.pattern)"
                if (-not $seen.Contains($key)) {
                    [void]$seen.Add($key)
                    $script:userExceptions.Add($items)
                }
            }
        } catch {}
    }
    $script:userExceptionsLoadedCount = $script:userExceptions.Count
}

Load-UserExceptions

function Save-UserExceptions() {
    $targetPath = Get-ExceptionsFilePath
    $dir = Split-Path $targetPath
    if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $json = ConvertTo-Json -InputObject @($script:userExceptions) -Depth 4
    [System.IO.File]::WriteAllText($targetPath, $json, [System.Text.Encoding]::UTF8)
}

function Test-IsUserException($fileHash, $classHash, $entryPath, $pattern, $tier, $fileName) {
    foreach ($ex in $script:userExceptions) {
        $exHash = "$($ex.sha256)".Trim().ToLower()
        if (-not $exHash) { continue }

        # Hash must match either the container file hash or the specific class bytecode hash
        $hashMatch = ($fileHash -and $fileHash.ToLower() -eq $exHash) -or ($classHash -and $classHash.ToLower() -eq $exHash)
        if (-not $hashMatch) { continue }

        # Tier 1 Critical Protection: wildcard '*' pattern is NOT permitted for Tier 1
        if ($tier -eq 1 -and ($ex.pattern -eq '*' -or -not $ex.pattern)) { continue }

        # Target entry or file name match
        $entryMatch = (-not $ex.entry -or $ex.entry -eq '*' -or $entryPath -like $ex.entry -or ($fileName -and $fileName -like $ex.entry) -or ($fileName -and $fileName -like $ex.target))
        $patternMatch = (-not $ex.pattern -or $ex.pattern -eq '*' -or $pattern -like $ex.pattern)

        if ($entryMatch -and $patternMatch) {
            return $ex
        }
    }
    return $null
}

function Get-ExpiredExceptionNotice($fileHash, $classHash, $fileName, $entryPath) {
    foreach ($ex in $script:userExceptions) {
        $exTarget = "$($ex.target)".Trim()
        $exEntry = "$($ex.entry)".Trim()
        $nameMatch = ($fileName -and $fileName -like $exTarget) -or ($entryPath -and $entryPath -like $exEntry)
        if ($nameMatch) {
            $exHash = "$($ex.sha256)".Trim().ToLower()
            $matched = ($fileHash -and $fileHash.ToLower() -eq $exHash) -or ($classHash -and $classHash.ToLower() -eq $exHash)
            if (-not $matched) {
                $hashShort = if ($ex.sha256.Length -ge 10) { $ex.sha256.Substring(0,10) + "..." } else { $ex.sha256 }
                return "Stored exception for '$exTarget' expired because the file changed (stored SHA-256: $hashShort)"
            }
        }
    }
    return $null
}

function New-Hit($tier, $entry, $pattern, $text, $hash) {
    [PSCustomObject]@{ Tier = $tier; Entry = $entry; Pattern = $pattern; Text = $text; Hash = $hash }
}

# Hits are recorded unfiltered; whitelisting is applied later, once the owning file's scope is known.
function Add-RawHits($hits, $raw) {
    foreach ($h in $raw) {
        $hHash = if ($h.Length -gt 4) { $h[4] } else { "" }
        $hits.Add((New-Hit ([int]$h[0]) $h[1] $h[2] $h[3] $hHash))
    }
}

function Add-ClassHits($hits, [byte[]]$bytes, $entryName) {
    $raw = [System.Collections.Generic.List[string[]]]::new()
    [PzmgClassFile]::ScanClass($bytes, $entryName, $raw)
    Add-RawHits $hits $raw
}

# Scans a jar on disk (nested archives and embedded natives included). $classHashes (optional) collects class SHA-256s.
function Add-JarHits($hits, $path, $classHashes) {
    $raw = [System.Collections.Generic.List[string[]]]::new()
    $fs = [System.IO.File]::OpenRead($path)
    try { [PzmgClassFile]::ScanArchive($fs, "", $raw, $classHashes) }
    finally { $fs.Dispose() }
    Add-RawHits $hits $raw
}

function Select-UnlistedHits($hits, $scope, $fileHash = "", $fileName = "") {
    $critical = [System.Collections.Generic.List[object]]::new()
    $warning = [System.Collections.Generic.List[object]]::new()
    $userEx = [System.Collections.Generic.List[object]]::new()
    foreach ($h in $hits) {
        if (Test-IsWhitelisted $scope $h.Entry $h.Pattern -Tier1:($h.Tier -eq 1)) { continue }
        $ex = Test-IsUserException $fileHash $h.Hash $h.Entry $h.Pattern $h.Tier $fileName
        if ($ex) {
            $userEx.Add([PSCustomObject]@{ Hit = $h; Exception = $ex })
            continue
        }
        if ($h.Tier -eq 1) { $critical.Add($h) } else { $warning.Add($h) }
    }
    return [PSCustomObject]@{ Critical = $critical; Warning = $warning; UserExceptions = $userEx }
}

# Loads install manifests from a game folder. Returns the paths of manifest entries that are missing on disk.
function Read-InstallManifests($gm) {
    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $installManifests.Keys) {
        $mf = Join-Path $gm $name
        if (-not (Test-Path -LiteralPath $mf)) { continue }
        foreach ($line in [System.IO.File]::ReadAllLines($mf)) {
            if (-not $line -or $line.StartsWith('#')) { continue }
            $rel, $sha = $line -split ' ', 2
            $full = [System.IO.Path]::GetFullPath((Join-Path $gm ($rel -replace '/', '\')))
            $gmPrefix = [System.IO.Path]::GetFullPath($gm).TrimEnd('\') + '\'
            if (-not $full.StartsWith($gmPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            if (-not (Test-Path -LiteralPath $full)) { $missing.Add($full); continue }
            $manifestFiles[$full.ToLower()] = @($sha.Trim().ToLower(), $installManifests[$name])
            $manifestHashes[$sha.Trim().ToLower()] = $installManifests[$name]
        }
    }
    return ,$missing
}

function Audit-PzEngine($gm, $reportLines) {
    $pzJarPath = "$gm\projectzomboid.jar"
    if (-not (Test-Path -LiteralPath $pzJarPath)) {
        return $null
    }

    Write-Host "`nAuditing Base Game Engine (projectzomboid.jar)..." -ForegroundColor Cyan
    $reportLines.Add("Base Game Engine Audit: $pzJarPath")

    $pzNonStockPackages = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $hits = [System.Collections.Generic.List[object]]::new()
    $total = 0

    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($pzJarPath)
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith(".class")) {
                $total++
                $parts = $entry.FullName.Split('/')
                if (-not $stockPzPackages.Contains($parts[0])) {
                    $pkg = if ($parts.Length -gt 2) { "$($parts[0]).$($parts[1])" } else { $parts[0] }
                    [void]$pzNonStockPackages.Add($pkg)
                }
            }
        }
        $zip.Dispose()
        Add-JarHits $hits $pzJarPath $null
    } catch {
        Clear-ModProgressBar
        Write-Host "  [?] Notice: Could not read projectzomboid.jar (file locked or in use)." -ForegroundColor Yellow
        return $null
    }

    $pzHash = Get-CachedFileHash $pzJarPath
    $res = Select-UnlistedHits $hits "engine" $pzHash "projectzomboid.jar"
    if ($res.UserExceptions -and $res.UserExceptions.Count -gt 0) {
        $script:statsUserExceptions += $res.UserExceptions.Count
        foreach ($ue in $res.UserExceptions) {
            $h = $ue.Hit
            Write-Host "    [USER EXCEPTION] $($h.Entry) -> $($h.Pattern) (SHA-256 verified)" -ForegroundColor DarkCyan
            $reportLines.Add("    [USER EXCEPTION] $($pzJarPath) ($($h.Entry) -> $($h.Pattern) [SHA-256 verified])")
        }
    }
    $pzCritical = @($res.Critical | ForEach-Object { "$($_.Entry) -> contains '$($_.Pattern)'" })
    # Tier 2 only matters for classes injected by mods: stock engine code legitimately uses these APIs
    $pzInjectedWarnings = @($res.Warning | Where-Object { -not $stockPzPackages.Contains($_.Entry.Split('/')[0]) } |
        ForEach-Object { "$($_.Entry) -> $($_.Pattern)" })

    if ($pzCritical.Count -gt 0) {
        Write-Host "  [CRITICAL THREAT] Base Game Engine Compromised: $pzJarPath" -ForegroundColor Red
        $reportLines.Add("  [CRITICAL THREAT] Base Game Engine Compromised: $pzJarPath")
        $pzCritical | Select-Object -Unique | ForEach-Object {
            Write-Host "    [!] $_" -ForegroundColor Red
            $reportLines.Add("    - $_")
        }
        Write-Host "    [!] ACTION REQUIRED: Run Steam 'Verify integrity of game files' immediately to restore clean official game files." -ForegroundColor Yellow
        $reportLines.Add("    - ACTION REQUIRED: Verify integrity of game files via Steam.")
    } elseif ($pzNonStockPackages.Count -gt 0) {
        Write-Host "  [i] Notice: projectzomboid.jar contains 3rd-party mod patches ($($pzNonStockPackages -join ', '))" -ForegroundColor Cyan
        $reportLines.Add("  [i] Notice: projectzomboid.jar contains 3rd-party mod patches ($($pzNonStockPackages -join ', '))")
        if ($pzInjectedWarnings.Count -gt 0) {
            Write-Host "  [WARNING / SUSPICIOUS] Injected mod classes contain elevated capabilities:" -ForegroundColor Yellow
            $reportLines.Add("  [WARNING / SUSPICIOUS] Injected mod classes contain elevated capabilities:")
            $pzInjectedWarnings | Select-Object -Unique | ForEach-Object {
                Write-Host "    [*] $_" -ForegroundColor Yellow
                $reportLines.Add("    - $_")
            }
        } else {
            Write-Host "  [OK] Injected mod patches verified clean (0 malicious payloads)." -ForegroundColor Green
            $reportLines.Add("  [OK] Injected mod patches verified clean (0 malicious payloads).")
        }
    } else {
        Write-Host "  [OK] Base Engine Verified Clean: projectzomboid.jar ($total classes verified, 0 threats)" -ForegroundColor Green
        $reportLines.Add("  [OK] Base Engine Verified Clean: projectzomboid.jar ($total classes verified, 0 threats)")
    }

    return [PSCustomObject]@{
        Critical = $pzCritical.Count
        Warnings = $pzInjectedWarnings.Count
        NonStock = $pzNonStockPackages.Count
        Classes  = $total
    }
}

Write-Host "`nScanning Targets Discovered:" -ForegroundColor White
if ($targets.Workshop.Count -gt 0) {
    Write-Host "  [Steam Workshop Mods] ($($targets.Workshop.Count) Location):" -ForegroundColor Cyan
    $targets.Workshop | ForEach-Object { Write-Host "    -> $_" -ForegroundColor DarkGray }
}
if ($targets.GameRoot.Count -gt 0) {
    Write-Host "  [Main Game Directory] ($($targets.GameRoot.Count) Location):" -ForegroundColor Cyan
    $targets.GameRoot | ForEach-Object { Write-Host "    -> $_" -ForegroundColor DarkGray }
}
if ($targets.UserMods.Count -gt 0) {
    Write-Host "  [Local User Mods] ($($targets.UserMods.Count) Location):" -ForegroundColor Cyan
    $targets.UserMods | ForEach-Object { Write-Host "    -> $_" -ForegroundColor DarkGray }
}

# 3.7. Auto-Scan Setup: writes Project Zomboid's Steam Launch Options so every launch runs a Quick Scan first.
# Steam keeps them per account in userdata\<id>\config\localconfig.vdf (apps > 108600 > LaunchOptions) and
# rewrites that file when it exits, so Steam must be closed while it is edited.
$ourLaunchPrefixRe = '"[^"]*(PZ-ModGuard\.bat|pz-modguard\.sh)" --launch '

# Adds (or with $prefix = $null removes) "<script>" --launch in front of %command%, keeping the user's own options
function Get-NewLaunchOptions($current, $prefix) {
    $opts = [regex]::Replace($current, $ourLaunchPrefixRe, '', 'IgnoreCase')
    if (-not $prefix) { if ($opts.Trim() -eq '%command%') { return '' } else { return $opts } }
    $i = $opts.IndexOf('%command%')
    if ($i -ge 0) { return $opts.Substring(0, $i) + "$prefix " + $opts.Substring($i) }
    return "$prefix %command% $opts".TrimEnd()
}

function Set-SteamLaunchOptions($vdfPath, $prefix) {
    $text = [System.IO.File]::ReadAllText($vdfPath)
    $appPath = 'userlocalconfigstore/software/valve/steam/apps/108600'
    $stack = [System.Collections.Generic.List[string]]::new()
    $key = $null; $appOpen = -1; $value = $null
    foreach ($m in [regex]::Matches($text, '"((?:[^"\\]|\\.)*)"|[{}]|//[^\n]*')) {
        $t = $m.Value
        if ($t.StartsWith('//')) { continue }
        if ($t -eq '{') {
            $stack.Add("$key".ToLower()); $key = $null
            if (($stack -join '/') -eq $appPath) { $appOpen = $m.Index + 1 }
        } elseif ($t -eq '}') {
            if ($stack.Count -gt 0) { $stack.RemoveAt($stack.Count - 1) }
        } elseif ($null -eq $key) {
            $key = $m.Groups[1].Value
        } else {
            if (($stack -join '/') -eq $appPath -and $key -eq 'LaunchOptions') { $value = $m }
            $key = $null
        }
    }
    if ($appOpen -lt 0) { return "skipped (Project Zomboid has not been played on this account)" }
    $current = if ($value) { [regex]::Replace($value.Groups[1].Value, '\\(.)', '$1') } else { '' }
    $new = Get-NewLaunchOptions $current $prefix
    if ($new -eq $current) { return "already up to date" }
    $quoted = '"' + $new.Replace('\', '\\').Replace('"', '\"') + '"'
    if ($value) { $text = $text.Remove($value.Index, $value.Length).Insert($value.Index, $quoted) }
    else { $text = $text.Insert($appOpen, "`n`t`t`t`t`t`t`"LaunchOptions`"`t`t$quoted") }
    Copy-Item -LiteralPath $vdfPath "$vdfPath.pzmg-backup" -Force
    [System.IO.File]::WriteAllText($vdfPath, $text, (New-Object System.Text.UTF8Encoding $false))
    if ($new) { return "Launch Options set to: $new" } else { return "Launch Options cleared" }
}

function Install-AutoScan([switch]$Remove) {
    if (-not $steamPath -or -not (Test-Path -LiteralPath "$steamPath\userdata")) {
        Write-Host "`n[!] Steam was not found, so the Launch Options cannot be set automatically." -ForegroundColor Red
        return
    }
    if (Get-Process steam -ErrorAction SilentlyContinue) {
        Write-Host "`nSteam is running. It overwrites its settings when it exits, so it has to be closed first." -ForegroundColor Yellow
        if ((Read-Host "Close Steam now? [Y/N]") -notmatch '^[Yy]') { Write-Host "Cancelled. Nothing was changed."; return }
        Start-Process "$steamPath\steam.exe" -ArgumentList "-shutdown"
        for ($i = 0; $i -lt 60 -and (Get-Process steam -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
        if (Get-Process steam -ErrorAction SilentlyContinue) {
            Write-Host "[!] Steam is still running. Close it, then choose this option again. Nothing was changed." -ForegroundColor Red
            return
        }
    }
    $prefix = $null
    if (-not $Remove) {
        # A fixed copy, so the Launch Options keep working after the downloaded file is moved or deleted
        $dir = Join-Path $env:LOCALAPPDATA "PZ-ModGuard"
        $dest = Join-Path $dir "PZ-ModGuard.bat"
        $destPs1 = Join-Path $dir "PZ-ModGuard.ps1"
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        if ($selfPath -and $selfPath -ne $dest -and (Test-Path -LiteralPath $selfPath)) { Copy-Item -LiteralPath $selfPath $dest -Force }
        if ($scriptPath -and $scriptPath -ne $destPs1 -and (Test-Path -LiteralPath $scriptPath)) { Copy-Item -LiteralPath $scriptPath $destPs1 -Force }
        $prefix = "`"$dest`" --launch"
        Write-Host "`nInstalled scanner: $dest" -ForegroundColor Green
    }
    foreach ($vdf in Get-ChildItem -Path "$steamPath\userdata\*\config\localconfig.vdf" -ErrorAction SilentlyContinue) {
        $account = $vdf.Directory.Parent.Name
        try { Write-Host "  Steam account ${account}: $(Set-SteamLaunchOptions $vdf.FullName $prefix)" }
        catch { Write-Host "  Steam account ${account}: failed ($_)" -ForegroundColor Red }
    }
    if ($Remove) {
        Write-Host "`nAuto-Scan removed. You can delete $env:LOCALAPPDATA\PZ-ModGuard." -ForegroundColor Green
    } else {
        Write-Host "`nDone. Start Steam: every Project Zomboid launch now runs a Quick Scan first." -ForegroundColor Green
        Write-Host "A backup of each changed file was saved as localconfig.vdf.pzmg-backup." -ForegroundColor DarkGray
    }
}

function Show-ExceptionsMenu() {
    while ($true) {
        Clear-Host
        $exFile = Get-ExceptionsFilePath
        Write-Host "=================================================================" -ForegroundColor Cyan
        Write-Host "                    USER SHA-256 EXCEPTIONS                      " -ForegroundColor Cyan
        Write-Host "=================================================================" -ForegroundColor Cyan
        Write-Host "Config File: $exFile" -ForegroundColor DarkGray
        Write-Host "Active Exceptions: $($script:userExceptions.Count)" -ForegroundColor White
        Write-Host ""
        Write-Host "  [1] List All Active Exceptions" -ForegroundColor White
        Write-Host "  [2] Add Exception Manually (File Drag-and-Drop or Path)" -ForegroundColor White
        Write-Host "  [3] Remove an Exception" -ForegroundColor White
        Write-Host "  [4] Open Exceptions File in Notepad" -ForegroundColor White
        Write-Host "  [5] Clear All Exceptions" -ForegroundColor White
        Write-Host "  [B] Back to Main Menu" -ForegroundColor DarkGray
        Write-Host "=================================================================" -ForegroundColor Cyan
        Write-Host ""
        $exChoice = Read-Host "Select option [1-5, B]"
        switch ($exChoice) {
            "1" {
                Write-Host ""
                if ($script:userExceptions.Count -eq 0) {
                    Write-Host "  No user exceptions defined yet." -ForegroundColor Yellow
                } else {
                    $idx = 0
                    foreach ($e in $script:userExceptions) {
                        $idx++
                        Write-Host "  [$idx] Target: $($e.target) | Entry: $($e.entry) | Pattern: $($e.pattern)" -ForegroundColor Cyan
                        Write-Host "      SHA-256: $($e.sha256)" -ForegroundColor DarkGray
                        if ($e.comment) { Write-Host "      Note:    $($e.comment)" -ForegroundColor Gray }
                    }
                }
                Write-Host ""
                pause
            }
            "2" {
                Write-Host ""
                $p = Read-Host "Enter or drag-and-drop the file to exempt (.jar, .class, .dll, etc.)"
                $p = $p.Trim().Trim('"').Trim("'")
                if (-not (Test-Path -LiteralPath $p)) {
                    Write-Host "`n[!] File not found: $p" -ForegroundColor Red
                    Start-Sleep -Seconds 2
                    continue
                }
                $leaf = Split-Path $p -Leaf
                $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower()
                Write-Host "  File:    $leaf" -ForegroundColor Cyan
                Write-Host "  SHA-256: $hash" -ForegroundColor DarkGray
                $ent = Read-Host "Enter class entry to exempt (or press [ENTER] for entire file '*')"
                if ([string]::IsNullOrWhiteSpace($ent)) { $ent = "*" }
                $pat = Read-Host "Enter API pattern to exempt (or press [ENTER] for all warnings '*')"
                if ([string]::IsNullOrWhiteSpace($pat)) { $pat = "*" }
                $note = Read-Host "Enter optional note/comment (e.g. '$leaf LLM mod')"
                
                $newEx = [PSCustomObject]@{
                    sha256 = $hash
                    target = $leaf
                    entry = $ent
                    pattern = $pat
                    comment = $note
                    date_added = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
                }
                $script:userExceptions.Add($newEx)
                Save-UserExceptions
                Write-Host "`n[+] Exception added successfully!" -ForegroundColor Green
                Start-Sleep -Seconds 2
            }
            "3" {
                Write-Host ""
                if ($script:userExceptions.Count -eq 0) {
                    Write-Host "  No exceptions to remove." -ForegroundColor Yellow
                    Start-Sleep -Seconds 2
                    continue
                }
                $idx = 0
                foreach ($e in $script:userExceptions) {
                    $idx++
                    Write-Host "  [$idx] $($e.target) ($($e.entry) -> $($e.pattern))" -ForegroundColor White
                }
                $rem = Read-Host "`nEnter item number to remove (or [C] to cancel)"
                if ($rem -match '^\d+$' -and [int]$rem -ge 1 -and [int]$rem -le $script:userExceptions.Count) {
                    $removed = $script:userExceptions[[int]$rem - 1]
                    $script:userExceptions.RemoveAt([int]$rem - 1)
                    Save-UserExceptions
                    Write-Host "`n[-] Removed exception for $($removed.target)." -ForegroundColor Yellow
                    Start-Sleep -Seconds 2
                }
            }
            "4" {
                $targetFile = Get-ExceptionsFilePath
                if (-not (Test-Path -LiteralPath $targetFile)) { Save-UserExceptions }
                Start-Process "notepad.exe" $targetFile
            }
            "5" {
                $confirm = Read-Host "Are you sure you want to clear ALL exceptions? [Y/N]"
                if ($confirm -match '^[Yy]') {
                    $script:userExceptions.Clear()
                    Save-UserExceptions
                    Write-Host "`n[!] All exceptions cleared." -ForegroundColor Yellow
                    Start-Sleep -Seconds 2
                }
            }
            default {
                return
            }
        }
    }
}

# USER SCAN PROFILE SELECTION (preset by the batch header when launched from Steam with --launch)
if ($env:PZMG_PROFILE) {
    $prompt = $env:PZMG_PROFILE
} else {
    while ($true) {
        Write-Host "`n=================================================================" -ForegroundColor Cyan
        Write-Host "                      SELECT SCAN PROFILE                        " -ForegroundColor Cyan
        Write-Host "=================================================================" -ForegroundColor Cyan
        Write-Host "  [1] Quick Scan      - Workshop & User Mods (Fastest, ~1.5s) [DEFAULT]" -ForegroundColor White
        Write-Host "  [2] Full Deep Scan  - Complete Audit (Base Engine + Workshop + Overrides)" -ForegroundColor White
        Write-Host "  [3] Base Engine     - projectzomboid.jar Integrity & Security Audit" -ForegroundColor White
        Write-Host "  [4] Custom Target   - Scan a specific Mod Folder or .JAR file" -ForegroundColor White
        Write-Host "  [5] Custom Game Dir - Point to a GOG / Standalone / Custom PZ Folder" -ForegroundColor White
        Write-Host "  [6] Auto-Scan Setup - Scan automatically every time Project Zomboid starts (Steam)" -ForegroundColor White
        Write-Host "  [7] Remove Auto-Scan" -ForegroundColor White
        Write-Host "  [8] User Exceptions - Manage trusted SHA-256 exceptions ($($script:userExceptions.Count) Active)" -ForegroundColor White
        Write-Host "  [Q] Quit / Cancel" -ForegroundColor DarkGray
        Write-Host "=================================================================" -ForegroundColor Cyan
        Write-Host ""
        $prompt = Read-Host "Press [ENTER] for Quick Scan [1], or enter [1-8, Q]"
        if ($prompt -eq "6") { Install-AutoScan; pause; continue }
        if ($prompt -eq "7") { Install-AutoScan -Remove; pause; continue }
        if ($prompt -eq "8") { Show-ExceptionsMenu; continue }
        if ($prompt -match "^[Qq]") {
            Write-Host "`nScan cancelled by user." -ForegroundColor Yellow
            return
        }
        break
    }
}
$choice = if ([string]::IsNullOrWhiteSpace($prompt)) { "1" } else { $prompt.Trim() }

$scanProfileName = "Quick Scan"
$doScanEngine = $false
$doScanWorkshop = $false
$doScanUserMods = $false
$doScanLooseClasses = $false
$doScanLauncher = $false
$customPath = $null

switch ($choice) {
    "1" {
        $scanProfileName = "Quick Scan"
        $doScanWorkshop = $true
        $doScanUserMods = $true
        $doScanLauncher = $true
        $doScanLooseClasses = $false
        $doScanEngine = $false
    }
    "2" {
        $scanProfileName = "Full Deep Scan"
        $doScanWorkshop = $true
        $doScanUserMods = $true
        $doScanLauncher = $true
        $doScanLooseClasses = $true
        $doScanEngine = $true
    }
    "3" {
        $scanProfileName = "Base Game Engine Audit"
        $doScanEngine = $true
        $doScanLauncher = $true
        $doScanWorkshop = $false
        $doScanUserMods = $false
        $doScanLooseClasses = $false
    }
    "4" {
        $scanProfileName = "Custom Target Scan"
        Write-Host ""
        $customInput = Read-Host "Enter or drag-and-drop the path to the Mod folder or .JAR file"
        $customInput = $customInput.Trim().Trim('"').Trim("'")
        if (-not (Test-Path $customInput)) {
            Write-Host "`n[!] Path not found: $customInput" -ForegroundColor Red
            return
        }
        $customPath = $customInput
    }
    "5" {
        $scanProfileName = "Custom Game Directory Audit"
        Write-Host ""
        $customPz = Read-Host "Enter path to Project Zomboid directory (or drag folder here)"
        $customPz = $customPz.Trim().Trim('"').Trim("'")
        if (-not (Test-Path $customPz)) {
            Write-Host "`n[!] Directory not found: $customPz" -ForegroundColor Red
            return
        }
        $targets.GameRoot.Clear()
        $targets.GameRoot.Add($customPz)
        if (Test-Path "$customPz\mods") {
            if (-not $targets.UserMods.Contains("$customPz\mods")) { $targets.UserMods.Add("$customPz\mods") }
        }
        $doScanEngine = $true
        $doScanWorkshop = $false
        $doScanUserMods = $true
        $doScanLauncher = $true
        $doScanLooseClasses = $true
    }
    default {
        Write-Host "`nUnrecognized option '$choice'. Defaulting to [1] Quick Scan." -ForegroundColor Yellow
        $scanProfileName = "Quick Scan"
        $doScanWorkshop = $true
        $doScanUserMods = $true
        $doScanLauncher = $true
        $doScanLooseClasses = $false
        $doScanEngine = $false
    }
}

$allJars = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$allLooseClasses = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$allLuaFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
# Loose classes in a game folder sit on the classpath ahead of projectzomboid.jar ("." comes first), so they
# replace engine code at launch. They are scanned in every profile that audits the game folder.
$gameRootClasses = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$modNatives = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$doScanGameRoot = ($doScanLauncher -or $doScanEngine)

$nativeExts = @(
    ".exe", ".dll", ".so", ".dylib", ".sys", ".scr", ".com", ".msi",
    ".cpl", ".pif", ".lnk", ".reg", ".chm", ".scf", ".application", ".appref-ms",
    ".msix", ".appx", ".xll", ".ocx", ".drv", ".ax", ".efi",
    ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".sh", ".bash", ".zsh"
)
$disguisedExts = @(".bin", ".dat", ".pak", ".tmp", ".cache", ".raw")
$scanExts = @(".jar", ".class", ".lua", ".lbc", ".info") + $nativeExts + $disguisedExts
$toHashWs = [System.Collections.Generic.List[string]]::new()
$modInfoFindings = [System.Collections.Generic.List[object]]::new()

function Test-IsUnderUserMods($path) {
    foreach ($um in $targets.UserMods) {
        if ($path.StartsWith("$um\", [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Sorts one folder walk into jars, loose classes, Lua scripts, and native binaries / scripts
function Add-ModFiles($root, $collectJars, $collectClasses, $collectNatives) {
    $rootPrefix = [System.IO.Path]::GetFullPath($root).TrimEnd('\') + '\'
    foreach ($path in [PzmgClassFile]::FindFiles($root, $scanExts)) {
        $f = [System.IO.FileInfo]$path
        $ext = $f.Extension.ToLower()
        if ($ext -eq ".info") {
            if ($collectJars -and $f.Name -ieq "mod.info" -and $f.Length -le 1000000) {
                try {
                    $wm = [regex]::Match($f.FullName, '\\workshop\\content\\108600\\\d+\\')
                    $boundary = if ($wm.Success) { [System.IO.Path]::GetFullPath($f.FullName.Substring(0, $wm.Index + $wm.Length)).TrimEnd('\') + '\' } else { $rootPrefix }
                    foreach ($line in [System.IO.File]::ReadAllLines($f.FullName)) {
                        if ($line -match '^\s*javaJarFile\s*=\s*(.+?)\s*$') {
                            $relJ = $Matches[1].Trim().Trim('"').Trim("'")
                            if (-not $relJ) { continue }
                            $resolvedJ = if ([System.IO.Path]::IsPathRooted($relJ)) { [System.IO.Path]::GetFullPath($relJ) } else { [System.IO.Path]::GetFullPath((Join-Path $f.DirectoryName ($relJ -replace '/', '\'))) }
                            if (-not $resolvedJ.StartsWith($boundary, [System.StringComparison]::OrdinalIgnoreCase)) {
                                $modInfoFindings.Add(@("critical", "[CRITICAL] mod.info javaJarFile escapes mod directory: $($f.FullName) -> $relJ"))
                            } elseif ((Test-Path -LiteralPath $resolvedJ -PathType Leaf) -and ([System.IO.Path]::GetExtension($resolvedJ).ToLower() -ne ".jar")) {
                                $allJars.Add([System.IO.FileInfo]$resolvedJ)
                                $modInfoFindings.Add(@("warning", "[WARNING / SUSPICIOUS] mod.info javaJarFile points to non-JAR file: $($f.FullName) -> $relJ"))
                            }
                        }
                    }
                } catch {}
            }
            continue
        }
        if ($ext -eq ".jar") { if ($collectJars) { $allJars.Add($f) } }
        elseif ($ext -eq ".class") { if ($collectClasses) { $allLooseClasses.Add($f) } }
        elseif ($ext -in @(".lua", ".lbc")) { if ($collectJars) { $allLuaFiles.Add($f) } }
        elseif ($disguisedExts -contains $ext) {
            if ($collectNatives -and -not $f.Name.StartsWith("chunkdata_", [System.StringComparison]::OrdinalIgnoreCase) -and -not $f.Name.StartsWith("worldmap", [System.StringComparison]::OrdinalIgnoreCase)) {
                try {
                    $fs = [System.IO.File]::OpenRead($f.FullName)
                    try {
                        $hdr = New-Object byte[] 64
                        $nRead = $fs.Read($hdr, 0, 64)
                        if ($nRead -lt 64) { $hdr = $hdr[0..([math]::Max(0, $nRead - 1))] }
                        if ([PzmgClassFile]::IsClassMagic($hdr)) { $allLooseClasses.Add($f) }
                        elseif ([PzmgClassFile]::IsZipMagic($hdr)) { $allJars.Add($f) }
                        elseif ([PzmgClassFile]::IsLuaBytecode($hdr)) { $allLuaFiles.Add($f) }
                        elseif ([PzmgClassFile]::IsNativeMagic($hdr) -or ($nRead -ge 2 -and $hdr[0] -eq 0x23 -and $hdr[1] -eq 0x21)) { $modNatives.Add($f) }
                    } finally { $fs.Dispose() }
                } catch {}
            }
        }
        elseif ($collectNatives -and ($nativeExts -contains $ext -or [PzmgClassFile]::IsVersionedSo($f.Name)) -and $f.FullName -ne $selfPath -and $f.FullName -ne $scriptPath) { $modNatives.Add($f) }
        $wsScope = Get-WorkshopScope $f.FullName
        if ($doScanGameRoot -and $wsScope -and ($ext -eq ".jar" -or $nativeExts -contains $ext -or [PzmgClassFile]::IsVersionedSo($f.Name) -or ($ext -eq ".class" -and $manualClassOverrideScopes.ContainsKey($wsScope)))) {
            $toHashWs.Add($f.FullName)
        }
    }
}

if ($customPath) {
    if ((Get-Item $customPath) -is [System.IO.FileInfo]) {
        $cpItem = Get-Item $customPath
        $cpExt = $cpItem.Extension.ToLower()
        if ($cpExt -eq ".jar") {
            $allJars.Add($cpItem)
        } elseif ($cpExt -eq ".class") {
            $allLooseClasses.Add($cpItem)
        } elseif ($cpExt -in @(".lua", ".lbc")) {
            $allLuaFiles.Add($cpItem)
        } elseif ($nativeExts -contains $cpExt) {
            $modNatives.Add($cpItem)
        }
    } else {
        Add-ModFiles $customPath $true $true $true
    }
} else {
    foreach ($ws in $targets.Workshop) {
        if ($doScanWorkshop -or $doScanGameRoot) { Add-ModFiles $ws $doScanWorkshop ($doScanWorkshop -and $doScanLooseClasses) $doScanWorkshop }
    }
    if ($doScanUserMods) {
        foreach ($um in $targets.UserMods) { Add-ModFiles $um $true $doScanLooseClasses $true }
    }
    if ($doScanGameRoot) {
        foreach ($gm in $targets.GameRoot) {
            foreach ($path in [PzmgClassFile]::FindFiles($gm, @(".jar", ".class"))) {
                $f = [System.IO.FileInfo]$path
                if ($f.FullName -match '\\jre(64)?\\' -or (Test-IsUnderUserMods $f.FullName) -or
                    ($f.DirectoryName -eq $gm -and $stockPzJars -contains $f.Name)) { continue }
                if ($f.Extension -eq ".jar") { $allJars.Add($f) } else { $gameRootClasses.Add($f) }
            }
        }
    }
}

Write-Host "`nProfile Selected: $scanProfileName" -ForegroundColor Green
Write-Host "Items Queued for Inspection:" -ForegroundColor White
if ($doScanEngine) {
    Write-Host "  - Base Game Engine Audit (projectzomboid.jar Deep Malware & Integrity Scan)" -ForegroundColor DarkCyan
}
if ($allJars.Count -gt 0) {
    Write-Host "  - $($allJars.Count) Mod JAR Archives" -ForegroundColor DarkCyan
}
if ($gameRootClasses.Count -gt 0) {
    Write-Host "  - $($gameRootClasses.Count) Game Folder Code Overrides (loaded ahead of projectzomboid.jar)" -ForegroundColor DarkCyan
}
if ($allLooseClasses.Count -gt 0) {
    Write-Host "  - $($allLooseClasses.Count) Loose Class Overrides" -ForegroundColor DarkCyan
}
if ($allLuaFiles.Count -gt 0) {
    Write-Host "  - $($allLuaFiles.Count) Mod Lua Scripts & Bytecode" -ForegroundColor DarkCyan
}
if ($doScanLauncher) {
    Write-Host "  - Game Launcher Config (ProjectZomboid64.json, launcher .bat files, Java environment variables)" -ForegroundColor DarkCyan
}
if ($customPath) {
    Write-Host "  - Custom Target: $customPath" -ForegroundColor DarkCyan
}
Write-Host "  - All Locations for Rogue Native Binaries (.dll, .exe, scripts)" -ForegroundColor DarkCyan

if ($choice -eq "2") { $useScanCache = $false; $script:cleanCache.Clear() }
if ($useScanCache) { Load-ScanCache }

$scanSw = [System.Diagnostics.Stopwatch]::StartNew()
if ($toHashWs.Count -gt 0) {
    $hMap = [PzmgClassFile]::HashFilesParallel($toHashWs.ToArray())
    foreach ($kv in $hMap.GetEnumerator()) {
        $fileHashCache[$kv.Key.ToLower()] = $kv.Value
        $wsSc = Get-WorkshopScope $kv.Key
        if ($wsSc) { $workshopHashes[$kv.Value] = $wsSc }
    }
}

Write-Host "`nStarting $scanProfileName..." -ForegroundColor Green

$reportLines = [System.Collections.Generic.List[string]]::new()
$reportLines.Add("Project Zomboid Mod Security Scan Report - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$reportLines.Add("Scan Profile: $scanProfileName")
$reportLines.Add("DISCLAIMER: Provided 'AS IS' without warranty of any kind. No scanner can guarantee")
$reportLines.Add("100% threat detection. The authors assume no liability for damages or data loss.")
$reportLines.Add("==========================================================================")

$statsCritical = 0
$statsWarning = 0
$statsUserExceptions = 0
$promptWarnings = [System.Collections.Generic.List[object]]::new()

function Write-Finding($severity, $msg) {
    if ($severity -eq "critical") { $script:statsCritical++; $color = "Red" }
    elseif ($severity -eq "warning") { $script:statsWarning++; $color = "Yellow" }
    else { $color = "Cyan" }
    Write-Host "  $msg" -ForegroundColor $color
    $reportLines.Add("  $msg")
}

# JVM options that load code before the game starts: agents run with full control over the JVM
function Test-JvmOptions($text, $source) {
    foreach ($m in [regex]::Matches($text, '-(agentlib|agentpath|javaagent):[^\s"'']+')) {
        if ($whitelistedAgents -notcontains $m.Value) {
            Write-Finding "critical" "[CRITICAL] Unauthorized JVM Agent in ${source}: $($m.Value)"
        }
    }
    foreach ($m in [regex]::Matches($text, '(-Xbootclasspath|--patch-module|-Xpatch:)[^\s"'']*')) {
        Write-Finding "critical" "[CRITICAL] JVM class/module override in ${source}: $($m.Value)"
    }
    foreach ($m in [regex]::Matches($text, '-XX:(OnError|OnOutOfMemoryError)=("[^"]*"|''[^'']*''|[^\s"'']+)')) {
        Write-Finding "critical" "[CRITICAL] Arbitrary command hook in ${source}: $($m.Value)"
    }
    foreach ($m in [regex]::Matches($text, '-Djava\.system\.class\.loader=[^\s"'']+')) {
        Write-Finding "critical" "[CRITICAL] Custom system classloader in ${source}: $($m.Value)"
    }
    foreach ($m in [regex]::Matches($text, '-Djavax\.net\.ssl\.trustStore=[^\s"'']+')) {
        Write-Finding "warning" "[WARNING / SUSPICIOUS] Custom TLS trustStore in ${source}: $($m.Value)"
    }
    foreach ($m in [regex]::Matches($text, '-Djava\.library\.path=([^\s"'']+)')) {
        $v = $m.Groups[1].Value.ToLower()
        if ($v -match 'temp|appdata|downloads|workshop|\.\.') {
            Write-Finding "critical" "[CRITICAL] Suspicious native library path in ${source}: $($m.Value)"
        }
    }
    if ([regex]::IsMatch($text, '(?i)(?:^|[\s,=:"''-])policy\s*=\s*allow[-_]?all\b')) {
        Write-Finding "warning" "[WARNING / SUSPICIOUS] Dangerous ZombieBuddy setting in ${source}: 'policy=allow-all' disables Java mod confirmation prompts — remove it!"
    }
    foreach ($m in [regex]::Matches($text, '(?i)(?:^|[\s,=:"''-])(patches_jar\s*=\s*[^\s"'']+)')) {
        Write-Finding "critical" "[CRITICAL] Unauthorized ZombieBuddy patches_jar injection in ${source}: $($m.Groups[1].Value)"
    }
}

$scriptExtsSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
@(".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".sh", ".bash", ".zsh", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta") | ForEach-Object { [void]$scriptExtsSet.Add($_) }

function Test-NativeBinary($n, $scope, $where, $preScanned = $null) {
    $isScript = $scriptExtsSet.Contains($n.Extension)
    if ($knownNativeFrameworks.ContainsKey($n.Name)) {
        $expected, $desc = $knownNativeFrameworks[$n.Name]
        if (Test-InScope $scope $expected) {
            $nh = Get-CachedFileHash $n.FullName
            $bad = @()
            if ($null -ne $preScanned) { $bad = $preScanned }
            elseif (-not ($useScanCache -and $nh -and $script:cleanCache.Contains("$scope|$nh"))) {
                $bad = [PzmgClassFile]::ScanNativeFile($n.FullName, $true)
                if ($bad.Count -eq 0 -and $useScanCache -and $nh) { Mark-CleanHash $scope $nh }
            }
            if ($bad.Count -gt 0) {
                Write-Finding "critical" "[CRITICAL THREAT] Compromised Native Framework $($n.Name) ($($n.FullName)): contains '$($bad[0])'"
                return
            }
            if (-not $knownFrameworksFound.Contains($n.Name)) { $knownFrameworksFound.Add($n.Name) }
            Write-Host "  [KNOWN NATIVE FRAMEWORK] $($n.Name) ($desc)" -ForegroundColor Cyan
            $reportLines.Add("  [KNOWN NATIVE FRAMEWORK] $($n.FullName) - $desc")
        } else {
            Write-Finding "critical" "[CRITICAL] $($n.Name) is named like $desc but does not match its Workshop copy: $($n.FullName)"
        }
    } elseif (Test-IsKnownDevScript $scope $n.Name) {
        $nh = Get-CachedFileHash $n.FullName
        $bad = @()
        if ($null -ne $preScanned) { $bad = $preScanned }
        elseif (-not ($useScanCache -and $nh -and $script:cleanCache.Contains("$scope|$nh"))) {
            $bad = [PzmgClassFile]::ScanNativeFile($n.FullName, (-not $isScript))
        }
        $unlisted = @($bad | Where-Object { -not (Test-IsWhitelisted $scope $n.Name $_ -Tier1) })
        if ($unlisted.Count -gt 0) {
            Write-Finding "critical" "[CRITICAL THREAT] Compromised dev/install script $($n.Name) ($($n.FullName)): contains '$($unlisted[0])'"
            return
        }
        if ($useScanCache -and $nh) { Mark-CleanHash $scope $nh }
        Write-Host "  [i] Notice: Non-executing dev/install script: $($n.Name)" -ForegroundColor DarkGray
        $reportLines.Add("  [i] Notice: Non-executing dev/install script: $($n.FullName)")
    } elseif (Test-IsWhitelisted $scope $n.Name "native") {
        $nh = Get-CachedFileHash $n.FullName
        $bad = @()
        if ($null -ne $preScanned) { $bad = $preScanned }
        elseif (-not ($useScanCache -and $nh -and $script:cleanCache.Contains("$scope|$nh"))) {
            $checkApis = (-not $isScript) -and ($n.Name.ToLower() -notin @("ffmpeg.bin", "yt-dlp.bin", "tv_engine.bin"))
            $bad = [PzmgClassFile]::ScanNativeFile($n.FullName, $checkApis)
        }
        $unlisted = @($bad | Where-Object { -not (Test-IsWhitelisted $scope $n.Name $_ -Tier1) })
        if ($unlisted.Count -gt 0) {
            Write-Finding "critical" "[CRITICAL THREAT] Compromised whitelisted binary $($n.Name) ($($n.FullName)): contains '$($unlisted[0])'"
            return
        }
        if ($useScanCache -and $nh) { Mark-CleanHash $scope $nh }
    } else {
        $nHash = Get-CachedFileHash $n.FullName
        $ex = Test-IsUserException $nHash "" $n.Name "native" 1 $n.Name
        if ($ex) {
            $script:statsUserExceptions++
            Write-Host "  [USER EXCEPTION - CRITICAL CAPABILITY] $($n.Name) (SHA-256 verified)" -ForegroundColor DarkCyan
            $reportLines.Add("  [USER EXCEPTION - CRITICAL CAPABILITY] $($n.FullName) (SHA-256 verified)")
            return
        }
        $expNotice = Get-ExpiredExceptionNotice $nHash "" $n.Name $n.Name
        if ($expNotice) {
            Write-Finding "warning" "[!] $expNotice"
        }
        Write-Finding "critical" "[CRITICAL] Unauthorized Native Binary${where}: $($n.FullName)"
    }
}

# 5. EXECUTION A: Audit Game Root Directories
if ($doScanGameRoot) {
    foreach ($gm in $targets.GameRoot) {
        Write-Host "`nAuditing Main Game Directory: $gm" -ForegroundColor DarkGray
        $reportLines.Add("Main Game Directory: $gm")

        # A.1. Launcher Audit: JSON config, launcher scripts
        if ($doScanLauncher) {
            foreach ($cfgName in @("ProjectZomboid64.json", "ProjectZomboid32.json")) {
                $jsonPath = "$gm\$cfgName"
                if (Test-Path -LiteralPath $jsonPath) {
                    try {
                        $cfg = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
                        $mc = "$($cfg.mainClass)".Trim()
                        $cpList = @($cfg.classpath)
                        if ($mc -and $mc -notin @("zombie.gameStates.MainScreenState", "zombie/gameStates/MainScreenState")) {
                            $hasPzoJar = ($cpList | Where-Object { $_ -and ([System.IO.Path]::GetFileName("$_") -ieq "PZOptimEngine.jar") }).Count -gt 0
                            if ($mc -in @("com.pzoptimizer.PZOEntrypoint", "com/pzoptimizer/PZOEntrypoint") -and $hasPzoJar) {
                                Write-Finding "info" "[i] Notice: Known framework mainClass in ${cfgName}: $mc (PZO Engine Optimizer)"
                            } else {
                                Write-Finding "critical" "[CRITICAL] Hijacked mainClass in ${cfgName}: $mc"
                            }
                        }
                        if ($cfg.vmArgs) { Test-JvmOptions ($cfg.vmArgs -join ' ') $cfgName }
                        $gmFull = [System.IO.Path]::GetFullPath($gm).TrimEnd('\') + '\'
                        foreach ($cp in $cpList) {
                            if (-not $cp -or $cp -eq ".") { continue }
                            if ($cp -match '\.\.' -or [System.IO.Path]::IsPathRooted($cp)) {
                                $resolvedCp = if ([System.IO.Path]::IsPathRooted($cp)) { [System.IO.Path]::GetFullPath($cp) } else { [System.IO.Path]::GetFullPath((Join-Path $gm $cp)) }
                                if (-not $resolvedCp.StartsWith($gmFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                                    Write-Finding "critical" "[CRITICAL] Classpath escapes game directory in ${cfgName}: '$cp'"
                                }
                            }
                            if ($stockPzJars -notcontains $cp) {
                                Write-Finding "info" "[i] Notice: Launcher classpath includes '$cp' (scanned below)"
                            }
                        }
                    } catch {}
                }
            }
            foreach ($s in $stockPzScripts) {
                $sp = Join-Path $gm $s
                if (Test-Path -LiteralPath $sp) { Test-JvmOptions (Get-Content -LiteralPath $sp -Raw) $s }
            }
        }

        # A.2. Install manifests: class overrides a mod copied into the game folder, with their recorded SHA-256
        $missing = Read-InstallManifests $gm
        if ($missing.Count -gt 0) {
            Write-Finding "info" "[i] Notice: $($missing.Count) file(s) listed in an install manifest are missing (e.g. $($missing[0]))"
        }

        # A.3. Audit Native Binaries in Game Root
        $natives = Get-ChildItem -File -LiteralPath $gm -ErrorAction SilentlyContinue |
            Where-Object { ($nativeExts -contains $_.Extension.ToLower() -or [PzmgClassFile]::IsVersionedSo($_.Name)) -and $_.FullName -ne $selfPath -and $_.FullName -ne $scriptPath }
        foreach ($n in $natives) {
            $isStock = ($stockPzDlls -contains $n.Name -or $stockPzScripts -contains $n.Name -or $stockPzExes -contains $n.Name)
            if (-not $isStock) { Test-NativeBinary $n (Get-FileScope $n.FullName) " in Game Root" }
        }
        foreach ($sub in (Get-ChildItem -Directory -LiteralPath $gm -ErrorAction SilentlyContinue)) {
            if ($sub.Name.ToLower() -in @("jre", "jre64", "media", "mods", "logs", "workshop")) { continue }
            foreach ($nf in [PzmgClassFile]::FindFiles($sub.FullName, $nativeExts)) {
                $nItem = [System.IO.FileInfo]$nf
                if ($nItem.FullName -ne $selfPath -and $nItem.FullName -ne $scriptPath) {
                    Test-NativeBinary $nItem (Get-FileScope $nItem.FullName) " in $($sub.Name)/"
                }
            }
        }

        # A.4. Base Game Engine Integrity & Malware Audit (projectzomboid.jar)
        if ($doScanEngine) {
            $engineRes = Audit-PzEngine $gm $reportLines
            if ($engineRes) {
                $statsCritical += $engineRes.Critical
                $statsWarning += $engineRes.Warnings
            }
        }
    }

    # A.5. Java environment variables apply to every JVM the user starts, including the game's
    foreach ($var in "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS") {
        foreach ($level in "User", "Machine") {
            $val = [Environment]::GetEnvironmentVariable($var, $level)
            if ($val) {
                Write-Finding "info" "[i] Notice: $level environment variable $var is set: $val"
                Test-JvmOptions $val "$level environment variable $var"
            }
        }
    }
    # A.6. Steam Launch Options audit (read-only)
    if ($doScanLauncher -and $steamPath -and (Test-Path -LiteralPath "$steamPath\userdata")) {
        foreach ($vdf in Get-ChildItem -Path "$steamPath\userdata\*\config\localconfig.vdf" -ErrorAction SilentlyContinue) {
            try {
                $txt = [System.IO.File]::ReadAllText($vdf.FullName)
                $st = [System.Collections.Generic.List[string]]::new()
                $ky = $null; $val = $null
                foreach ($m in [regex]::Matches($txt, '"((?:[^"\\]|\\.)*)"|[{}]|//[^\n]*')) {
                    $t = $m.Value
                    if ($t.StartsWith('//')) { continue }
                    if ($t -eq '{') { $st.Add("$ky".ToLower()); $ky = $null }
                    elseif ($t -eq '}') { if ($st.Count -gt 0) { $st.RemoveAt($st.Count - 1) } }
                    elseif ($null -eq $ky) { $ky = $m.Groups[1].Value }
                    else {
                        if (($st -join '/') -eq 'userlocalconfigstore/software/valve/steam/apps/108600' -and $ky -ieq 'LaunchOptions') { $val = $m.Groups[1].Value }
                        $ky = $null
                    }
                }
                if ($val) {
                    $opts = [regex]::Replace($val, '\\(.)', '$1')
                    $cleaned = [regex]::Replace($opts, $ourLaunchPrefixRe, '', 'IgnoreCase')
                    Test-JvmOptions $cleaned "Steam Launch Options ($($vdf.Directory.Parent.Name))"
                }
            } catch {}
        }
    }
}

foreach ($mf in $modInfoFindings) {
    Write-Finding $mf[0] $mf[1]
}

# 6. EXECUTION B: Audit Native Binaries in Workshop & User Mod Dirs (parallel Aho-Corasick + SHA-256 clean cache)
if ($modNatives.Count -gt 0) {
    $toScanPaths = [System.Collections.Generic.List[string]]::new()
    $toScanFlags = [System.Collections.Generic.List[bool]]::new()
    foreach ($n in $modNatives) {
        $sc = Get-WorkshopScope $n.FullName
        $isKnown = $knownNativeFrameworks.ContainsKey($n.Name) -or (Test-IsKnownDevScript $sc $n.Name) -or (Test-IsWhitelisted $sc $n.Name "native")
        if (-not $isKnown) { continue }
        $nh = Get-CachedFileHash $n.FullName
        if ($useScanCache -and $nh -and $script:cleanCache.Contains("$sc|$nh")) { continue }
        $isScript = $scriptExtsSet.Contains($n.Extension)
        $chkApi = $knownNativeFrameworks.ContainsKey($n.Name) -or ((-not $isScript) -and ($n.Name.ToLower() -notin @("ffmpeg.bin", "yt-dlp.bin", "tv_engine.bin")))
        $toScanPaths.Add($n.FullName)
        $toScanFlags.Add($chkApi)
    }
    $natMap = @{}
    if ($toScanPaths.Count -gt 0) {
        $natMap = [PzmgClassFile]::ScanNativeFilesParallel($toScanPaths.ToArray(), $toScanFlags.ToArray())
    }
    foreach ($n in $modNatives) {
        $pre = if ($natMap.ContainsKey($n.FullName)) { $natMap[$n.FullName] } else { $null }
        Test-NativeBinary $n (Get-WorkshopScope $n.FullName) "" $pre
    }
}

function Write-ScanResult($name, $path, $res, $okLine, $expiredNotice = $null, $fileHash = "") {
    if ($expiredNotice) {
        Write-Host "  [!] Notice: $expiredNotice" -ForegroundColor Yellow
        $reportLines.Add("  [!] Notice: $expiredNotice")
    }
    if ($res.UserExceptions -and $res.UserExceptions.Count -gt 0) {
        $script:statsUserExceptions += $res.UserExceptions.Count
        foreach ($ue in $res.UserExceptions) {
            $h = $ue.Hit
            Write-Host "  [USER EXCEPTION] $name ($($h.Entry) -> $($h.Pattern) [SHA-256 verified])" -ForegroundColor DarkCyan
            $reportLines.Add("  [USER EXCEPTION] $path ($($h.Entry) -> $($h.Pattern) [SHA-256 verified])")
        }
    }
    if ($res.Critical.Count -gt 0) {
        $script:statsCritical++
        Write-Host "  [CRITICAL THREAT] $name" -ForegroundColor Red
        Write-Host "    Path: $path" -ForegroundColor DarkGray
        $reportLines.Add("[CRITICAL THREAT] $path")
        $res.Critical | ForEach-Object { $_.Text } | Select-Object -Unique | ForEach-Object {
            Write-Host "    [!] $_" -ForegroundColor Red
            $reportLines.Add("    - $_")
        }
        $res.Warning | ForEach-Object { $_.Text } | Select-Object -Unique | ForEach-Object {
            Write-Host "    [*] $_" -ForegroundColor Yellow
            $reportLines.Add("    - $_")
        }
    } elseif ($res.Warning.Count -gt 0) {
        $script:statsWarning++
        Write-Host "  [WARNING / SUSPICIOUS] $name" -ForegroundColor Yellow
        Write-Host "    Path: $path" -ForegroundColor DarkGray
        $reportLines.Add("[WARNING / SUSPICIOUS] $path")
        $res.Warning | ForEach-Object { $_.Text } | Select-Object -Unique | ForEach-Object {
            Write-Host "    [*] $_" -ForegroundColor Yellow
            $reportLines.Add("    - $_")
        }
        foreach ($w in $res.Warning) {
            $script:promptWarnings.Add([PSCustomObject]@{
                TargetName = $name
                TargetPath = $path
                FileHash = $fileHash
                Hit = $w
            })
        }
    } else {
        $suffix = if ($res.UserExceptions -and $res.UserExceptions.Count -gt 0) {
            $plural = if ($res.UserExceptions.Count -gt 1) { 's' } else { '' }
            " (with $($res.UserExceptions.Count) verified user exception$plural)"
        } else { "" }
        Write-Host "  $okLine$suffix" -ForegroundColor $(if ($okLine.StartsWith("[KNOWN")) { "Cyan" } else { "Green" })
        $reportLines.Add("  $okLine$suffix")
    }
}

# 7. EXECUTION C: Scan JAR Packages (parallel + SHA-256 clean cache + duplicate hash reuse)
if ($allJars.Count -gt 0) {
    Write-Host "`nScanning $($allJars.Count) Mod JAR Packages..." -ForegroundColor DarkGray
    $jarMeta = [System.Collections.Generic.List[object]]::new()
    $toScanJarPaths = [System.Collections.Generic.List[string]]::new()
    $toScanJarNeedCh = [System.Collections.Generic.List[bool]]::new()
    $seenScanHashes = @{}
    foreach ($jar in $allJars) {
        $jh = Get-CachedFileHash $jar.FullName
        $sc = Get-FileScope $jar.FullName
        $jarMeta.Add(@($jar, $sc, $jh))
        if ($useScanCache -and $jh -and $sc -and $script:cleanCache.Contains("$sc|$jh")) { continue }
        if ($jh -and $sc -and $seenScanHashes.ContainsKey($jh)) { continue }
        if ($jh) { $seenScanHashes[$jh] = $jar.FullName }
        $toScanJarPaths.Add($jar.FullName)
        $toScanJarNeedCh.Add((-not $sc))
    }
    $jarScanMap = @{}
    if ($toScanJarPaths.Count -gt 0) {
        $jarScanMap = [PzmgClassFile]::ScanJarsParallel($toScanJarPaths.ToArray(), $toScanJarNeedCh.ToArray())
    }
    foreach ($entry in $jarMeta) {
        $jar, $scope, $jarHash = $entry
        $hits = [System.Collections.Generic.List[object]]::new()
        $classHashes = $null
        if ($useScanCache -and $jarHash -and $scope -and $script:cleanCache.Contains("$scope|$jarHash")) {
            # verified clean by exact SHA-256 + rules fingerprint
        } else {
            $lookupKey = if ($jarScanMap.ContainsKey($jar.FullName)) { $jar.FullName } elseif ($jarHash -and $seenScanHashes.ContainsKey($jarHash)) { $seenScanHashes[$jarHash] } else { $jar.FullName }
            if ($jarScanMap.ContainsKey($lookupKey)) {
                $rArr = $jarScanMap[$lookupKey]
                if ($null -ne $rArr[2]) {
                    Write-Host "  [?] Notice: Could not read $($jar.Name) ($($rArr[2]))." -ForegroundColor Yellow
                    continue
                }
                if ($null -ne $rArr[0]) { Add-RawHits $hits $rArr[0] }
                $classHashes = $rArr[1]
            }
        }
        $origin = ""
        if (-not $scope -and $null -ne $classHashes -and $classHashes.Count -gt 0) {
            $scopes = @($classHashes | ForEach-Object { $manifestHashes[$_] } | Select-Object -Unique)
            if ($scopes.Count -eq 1 -and $scopes[0]) { $scope = $scopes[0]; $origin = ", classes match install manifest" }
        } elseif ($scope -and -not (Get-WorkshopScope $jar.FullName)) {
            $origin = ", identical to Workshop copy"
        }
        $expNotice = Get-ExpiredExceptionNotice $jarHash "" $jar.Name ""
        $res = Select-UnlistedHits $hits $scope $jarHash $jar.Name
        if ($useScanCache -and $jarHash -and $scope -and $res.Critical.Count -eq 0 -and $res.Warning.Count -eq 0 -and $res.UserExceptions.Count -eq 0 -and -not $expNotice) {
            Mark-CleanHash $scope $jarHash
        }
        $okLine = if (Test-InScope $scope $wsPZ3D) { "[KNOWN FRAMEWORK] $($jar.Name) (PZ3D Camera Engine - Verified 0 Malicious Payloads$origin)" }
            elseif (Test-InScope $scope $wsZombieBuddy) { "[KNOWN FRAMEWORK] $($jar.Name) (Mod Loader - Verified 0 Malicious Payloads$origin)" }
            elseif (Test-InScope $scope $wsRichPres) { "[OK] $($jar.Name) (Discord Rich Presence - Verified Clean$origin)" }
            elseif (Test-InScope $scope "pzo") { "[KNOWN FRAMEWORK] $($jar.Name) (PZO Engine Optimizer - Verified 0 Malicious Payloads)" }
            else { "[OK] $($jar.Name) ($($jar.Directory.Name)$origin)" }
        Write-ScanResult $jar.Name $jar.FullName $res $okLine $expNotice $jarHash
    }
}

# 8. EXECUTION D: Scan Loose .class Files
# D.1. Game folder overrides: verified against install manifests, then scanned with the manifest owner's scope
if ($gameRootClasses.Count -gt 0) {
    Write-Host "`nScanning $($gameRootClasses.Count) Game Folder Code Overrides..." -ForegroundColor DarkGray
    $byScope = @{}
    $modified = [System.Collections.Generic.List[string]]::new()
    $unmanaged = [System.Collections.Generic.List[string]]::new()
    $verifiedManual = @{}
    $cIdx = 0
    foreach ($cf in $gameRootClasses) {
        $cIdx++
        if ($cIdx % 50 -eq 0 -or $cIdx -eq $gameRootClasses.Count) {
            Show-ModProgressBar $cIdx $gameRootClasses.Count "Checking game folder classes"
        }
        try { $bytes = [System.IO.File]::ReadAllBytes($cf.FullName) } catch { continue }
        $gm = ($targets.GameRoot | Where-Object { $cf.FullName.StartsWith("$_\", [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)
        $rel = $cf.FullName.Substring($gm.Length + 1).Replace('\', '/')
        $fileHash = [PzmgClassFile]::Sha256($bytes)
        $scope = ""
        $m = $manifestFiles[$cf.FullName.ToLower()]
        if (-not $m) {
            $wsScope = if ($workshopHashes.ContainsKey($fileHash)) { $workshopHashes[$fileHash] } else { "" }
            if ($wsScope -and $manualClassOverrideScopes.ContainsKey($wsScope)) {
                $scope = $wsScope
                if (-not $verifiedManual.ContainsKey($wsScope)) { $verifiedManual[$wsScope] = [System.Collections.Generic.List[string]]::new() }
                $verifiedManual[$wsScope].Add($cf.FullName)
            } else {
                $unmanaged.Add($cf.FullName)
            }
        }
        elseif ($m[0] -ne $fileHash) { $modified.Add($cf.FullName) }
        else { $scope = $m[1] }
        if (-not $byScope.ContainsKey($scope)) { $byScope[$scope] = [System.Collections.Generic.List[object]]::new() }
        Add-ClassHits $byScope[$scope] $bytes $rel
    }
    Clear-ModProgressBar

    foreach ($f in $modified) { Write-Finding "critical" "[CRITICAL] Game folder class changed since its mod installed it: $f" }
    foreach ($wsScope in $verifiedManual.Keys) {
        $owner = $manualClassOverrideScopes[$wsScope]
        $paths = $verifiedManual[$wsScope]
        $msg = "  [i] Notice: $($paths.Count) verified game folder class override(s) identical to $owner ($wsScope):"
        Write-Host $msg -ForegroundColor Cyan
        $reportLines.Add($msg)
        $paths | Select-Object -First 10 | ForEach-Object { Write-Host "    [i] $_" -ForegroundColor DarkCyan; $reportLines.Add("    - $_") }
    }
    if ($unmanaged.Count -gt 0) {
        Write-Finding "warning" "[WARNING / SUSPICIOUS] $($unmanaged.Count) game folder class override(s) not listed in any install manifest:"
        $unmanaged | Select-Object -First 10 | ForEach-Object { Write-Host "    [*] $_" -ForegroundColor Yellow; $reportLines.Add("    - $_") }
    }
    foreach ($scope in $byScope.Keys) {
        $label = if ($scope) { "Game folder overrides from $scope" } else { "Game folder overrides without a verified source" }
        Write-ScanResult $label $label (Select-UnlistedHits $byScope[$scope] $scope) "[OK] Game folder overrides$(if ($scope) { " from $scope" }) clean."
    }
}

# D.2. Loose classes in Workshop / user mod folders (Full Deep Scan)
if ($allLooseClasses.Count -gt 0) {
    Write-Host "`nScanning $($allLooseClasses.Count) Loose Class Overrides..." -ForegroundColor DarkGray
    $byScope = @{}
    $cIdx = 0
    foreach ($cf in $allLooseClasses) {
        $cIdx++
        if ($cIdx % 50 -eq 0 -or $cIdx -eq $allLooseClasses.Count) {
            Show-ModProgressBar $cIdx $allLooseClasses.Count "Checking loose classes ($cIdx/$($allLooseClasses.Count))"
        }
        try { $bytes = [System.IO.File]::ReadAllBytes($cf.FullName) } catch { continue }
        $scope = Get-WorkshopScope $cf.FullName
        if (-not $byScope.ContainsKey($scope)) { $byScope[$scope] = [System.Collections.Generic.List[object]]::new() }
        Add-ClassHits $byScope[$scope] $bytes "$($cf.Directory.Name)/$($cf.Name)"
    }
    Clear-ModProgressBar
    foreach ($scope in $byScope.Keys) {
        $label = if ($scope) { "Loose classes in Workshop item $scope" } else { "Loose classes outside the Workshop" }
        Write-ScanResult $label $label (Select-UnlistedHits $byScope[$scope] $scope) "[OK] $label clean."
    }
}

# 8.3. EXECUTION E: Scan Mod Lua Scripts & Bytecode (parallel in C#, zero PowerShell<->.NET per-file overhead)
if ($allLuaFiles.Count -gt 0) {
    Write-Host "`nScanning $($allLuaFiles.Count) Mod Lua Scripts & Bytecode..." -ForegroundColor DarkGray
    $luaFlagged = 0
    $luaPaths = @($allLuaFiles | ForEach-Object { $_.FullName })
    $flaggedList = [PzmgClassFile]::ScanLuaFilesParallel($luaPaths)
    foreach ($item in $flaggedList) {
        $lfPath = [string]$item[0]
        $lHash = [string]$item[1]
        $rawHits = $item[2]
        $lfName = [System.IO.Path]::GetFileName($lfPath)
        $hits = [System.Collections.Generic.List[object]]::new()
        Add-RawHits $hits $rawHits
        $scope = Get-WorkshopScope $lfPath
        $expNotice = Get-ExpiredExceptionNotice $lHash "" $lfName ""
        $res = Select-UnlistedHits $hits $scope $lHash $lfName
        if ($res.Critical.Count -gt 0 -or $res.Warning.Count -gt 0 -or $res.UserExceptions.Count -gt 0 -or $expNotice) {
            $luaFlagged++
            Write-ScanResult $lfName $lfPath $res "[OK] $lfName clean." $expNotice $lHash
        }
    }
    if ($luaFlagged -eq 0) {
        Write-Host "  [OK] All $($allLuaFiles.Count) Mod Lua scripts verified clean (0 malicious webhooks or sandbox escapes)" -ForegroundColor Green
        $reportLines.Add("  [OK] All $($allLuaFiles.Count) Mod Lua scripts verified clean.")
    }
}

# 9. Final Audit Summary
Write-Host "`n=================================================================" -ForegroundColor Cyan
Write-Host "                        AUDIT SUMMARY                            " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
if ($useScanCache) { Save-ScanCache }
$scanSw.Stop()
$elapsedStr = "{0:F2}s" -f $scanSw.Elapsed.TotalSeconds
Write-Host "Profile Executed:      $scanProfileName ($elapsedStr)"
Write-Host "Workshop Locations:    $($targets.Workshop.Count)"
Write-Host "Game Root Locations:   $($targets.GameRoot.Count)"
Write-Host "User Mod Locations:    $($targets.UserMods.Count)"
if ($doScanEngine) {
    Write-Host "Base Game Engines:     $($targets.GameRoot.Count) Audited"
} else {
    Write-Host "Base Game Engines:     Skipped (Included in Full Deep Scan)"
}
Write-Host "Total Mod JARs:        $($allJars.Count) Scanned"
Write-Host "Total Mod Lua Files:   $($allLuaFiles.Count) Scanned"
if ($doScanGameRoot) {
    Write-Host "Game Folder Overrides: $($gameRootClasses.Count) Scanned"
}
if ($doScanLooseClasses) {
    Write-Host "Loose Class Overrides: $($allLooseClasses.Count) Scanned"
} else {
    Write-Host "Loose Class Overrides: Skipped (Included in Full Deep Scan)"
}

if ($knownFrameworksFound.Count -gt 0) {
    Write-Host "Known Native Frameworks: $($knownFrameworksFound.Count) Audited ($($knownFrameworksFound -join ', '))" -ForegroundColor Cyan
}
if ($statsUserExceptions -gt 0) {
    Write-Host "User Exceptions:       $statsUserExceptions Active (SHA-256 Verified)" -ForegroundColor DarkCyan
}

if ($statsCritical -eq 0 -and $statsWarning -eq 0) {
    if ($knownFrameworksFound.Count -gt 0) {
        Write-Host "`nRESULT: ALL TARGETS CLEAN. No malicious payloads or unauthorized threats detected." -ForegroundColor Green
        Write-Host "Notice: $($knownFrameworksFound.Count) known 3rd-party framework(s) detected with elevated system hooks ($($knownFrameworksFound -join ', ')). Verified clean." -ForegroundColor Cyan
    } else {
        Write-Host "`nRESULT: ALL TARGETS CLEAN. No threats or unauthorized modifications detected." -ForegroundColor Green
    }
    if ($statsUserExceptions -gt 0) {
        Write-Host "Notice: $statsUserExceptions user exception(s) active and verified by SHA-256." -ForegroundColor DarkCyan
    }
} elseif ($statsCritical -eq 0 -and $statsWarning -gt 0) {
    Write-Host "`nRESULT: CAUTION. $statsWarning item(s) have suspicious indicators requiring review." -ForegroundColor Yellow
} else {
    Write-Host "`nRESULT: DANGER! $statsCritical critical threat(s) detected! Do not launch game." -ForegroundColor Red
}

# Saved next to the script: under Steam --launch the working directory is the game folder
$reportPath = if ($selfPath) { Join-Path (Split-Path $selfPath) "pz_mod_scan_report.txt" } else { ".\pz_mod_scan_report.txt" }
try {
    $reportLines.Add("")
    $reportLines.Add("==========================================================================")
    $reportLines.Add("Notice: PZ-ModGuard is an independent open-source tool and is not affiliated")
    $reportLines.Add("with The Indie Stone or Valve Corporation. Scanned mods are run at your own risk.")
    [System.IO.File]::WriteAllLines($reportPath, $reportLines)
    Write-Host "`nDetailed report saved to: $reportPath" -ForegroundColor DarkGray
} catch {}

# Interactive Post-Scan Prompt for Warnings
if (-not $env:PZMG_PROFILE -and $promptWarnings.Count -gt 0) {
    Write-Host ""
    $saveEx = Read-Host "Would you like to save any detected warning(s) as a trusted SHA-256 exception? [Y/N]"
    if ($saveEx -match '^[Yy]') {
        Write-Host "`nDetected Suspicious Items:" -ForegroundColor Cyan
        $wIdx = 0
        foreach ($pw in $promptWarnings) {
            $wIdx++
            Write-Host "  [$wIdx] $($pw.TargetName)" -ForegroundColor Yellow
            Write-Host "      Entry:   $($pw.Hit.Entry)" -ForegroundColor DarkGray
            Write-Host "      Warning: $($pw.Hit.Pattern)" -ForegroundColor DarkGray
            $hashShow = if ($pw.FileHash) { $pw.FileHash } else { $pw.Hit.Hash }
            Write-Host "      SHA-256: $hashShow" -ForegroundColor DarkGray
        }
        $picks = Read-Host "`nEnter item number(s) to trust (e.g. '1' or '1,2'), or [C] to cancel"
        if ($picks -and $picks -notmatch '^[Cc]') {
            $indices = $picks -split '[, ]+' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ }
            foreach ($idx in $indices) {
                if ($idx -ge 1 -and $idx -le $promptWarnings.Count) {
                    $item = $promptWarnings[$idx - 1]
                    $choiceType = Read-Host "Trust entire file '$($item.TargetName)' [F] or only this specific class [C]? [Default: F]"
                    $targetHash = if ($choiceType -match '^[Cc]' -and $item.Hit.Hash) { $item.Hit.Hash } else {
                        if ($item.FileHash) { $item.FileHash } else { $item.Hit.Hash }
                    }
                    $targetEntry = if ($choiceType -match '^[Cc]') { $item.Hit.Entry } else { "*" }
                    $targetPattern = if ($choiceType -match '^[Cc]') { $item.Hit.Pattern } else { "*" }
                    $comment = Read-Host "Enter optional note for this exception (e.g. '$($item.TargetName) LLM mod')"

                    $newEx = [PSCustomObject]@{
                        sha256 = $targetHash.ToLower()
                        target = $item.TargetName
                        entry = $targetEntry
                        pattern = $targetPattern
                        comment = $comment
                        date_added = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
                    }
                    $script:userExceptions.Add($newEx)
                }
            }
            Save-UserExceptions
            Write-Host "`n[+] Exceptions saved to $(Get-ExceptionsFilePath)!" -ForegroundColor Green
            Write-Host "Future scans will verify this SHA-256 hash and suppress the warning as long as the file is unmodified." -ForegroundColor DarkCyan
            Start-Sleep -Seconds 2
        }
    }
}

# Exit code for the --launch gate in the batch header: 20 = critical, 10 = warnings only, 0 = clean.
# Anything else (e.g. 1 from a crash) means the scan did not finish and the gate asks before launching.
exit $(if ($statsCritical -gt 0) { 20 } elseif ($statsWarning -gt 0) { 10 } else { 0 })
