// Tray app: local HTTPS proxy. Where a site is blocked, it splits the TLS ClientHello
// into several TLS records, so the DPI box does not find the hostname in it.
// Traffic stays encrypted end to end and goes straight to the real server.
// Build with build.bat (uses the C# 5 compiler that ships with Windows).
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("dpi-bypass")]
[assembly: AssemblyProduct("dpi-bypass")]
[assembly: AssemblyVersion("1.0.0.0")]

static class Program
{
    const string Name = "dpi-bypass";
    static int Port = 8881; // the next free one if taken, up to 8889

    [STAThread]
    static void Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--restore") { Restore(args); return; }

        Application.EnableVisualStyles();
        bool first;
        using (new Mutex(true, Name, out first))
        {
            if (!first)
            {
                MessageBox.Show("Already running. Look for the round icon in the tray.", Name);
                return;
            }

            TcpListener listener = null;
            for (; listener == null; Port++)
            {
                listener = new TcpListener(IPAddress.Loopback, Port);
                try { listener.Start(); break; }
                catch (SocketException e)
                {
                    listener = null;
                    if (Port < 8889) continue;
                    MessageBox.Show("No free port between 8881 and 8889.\n" + e.Message, Name);
                    return;
                }
            }
            Task.Run(() => Accept(listener));

            // Watchdog: if this process is killed, the copy puts the proxy settings back.
            Process.Start(new ProcessStartInfo(Application.ExecutablePath,
                "--restore " + Process.GetCurrentProcess().Id) { UseShellExecute = false });

            RunTray(args.Contains("--autostart"));
        }
    }

    // ---------------------------------------------------------------- tray

    static void RunTray(bool quiet)
    {
        Icon on = Circle(Color.LimeGreen), off = Circle(Color.Gray);
        var tray = new NotifyIcon();
        var enabled = new ToolStripMenuItem("Enabled") { CheckOnClick = true };
        var autostart = new ToolStripMenuItem("Start with Windows") { CheckOnClick = true, Checked = Autostart };

        enabled.CheckedChanged += delegate
        {
            if (enabled.Checked) ProxyOn(); else ProxyOff();
            tray.Icon = enabled.Checked ? on : off;
            tray.Text = Name + (enabled.Checked ? ": on" : ": off");
        };
        autostart.CheckedChanged += delegate { Autostart = autostart.Checked; };

        tray.ContextMenuStrip = new ContextMenuStrip();
        tray.ContextMenuStrip.Items.AddRange(new ToolStripItem[] {
            enabled, autostart, new ToolStripSeparator(),
            new ToolStripMenuItem("Quit", null, delegate { Application.Exit(); }) });
        tray.DoubleClick += delegate { enabled.Checked = !enabled.Checked; };
        SystemEvents.SessionEnded += delegate { ProxyOff(); };

        enabled.Checked = true;
        tray.Visible = true;
        if (Autostart) Autostart = true; // the exe may have been moved
        if (!quiet) tray.ShowBalloonTip(5000, Name, "Running. Right-click this icon for options.", ToolTipIcon.None);
        Application.Run();
        tray.Visible = false;
        ProxyOff();
    }

    static Icon Circle(Color color)
    {
        var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        using (var brush = new SolidBrush(color))
        {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            g.FillEllipse(brush, 4, 4, 24, 24);
        }
        return Icon.FromHandle(bmp.GetHicon());
    }

    // ------------------------------------------------ Windows proxy settings

    const string InetKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string BackupKey = @"Software\" + Name;
    const string OurProxy = "https=127.0.0.1:888"; // plus the last digit of the port
    static readonly string[] ProxyValues = { "ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL" };

    [DllImport("wininet.dll")]
    static extern bool InternetSetOption(IntPtr h, int option, IntPtr buffer, int length);

    static bool IsOurs(RegistryKey inet)
    {
        return (inet.GetValue("ProxyServer") as string ?? "").StartsWith(OurProxy);
    }

    // Programs that read the PAC file use it, the rest (such as Discord's updater) use ProxyServer.
    static void ProxyOn()
    {
        using (var inet = Registry.CurrentUser.CreateSubKey(InetKey))
        using (var backup = Registry.CurrentUser.CreateSubKey(BackupKey))
        {
            // Settings that are already ours are left over from a crash: keep the older backup.
            if (!IsOurs(inet)) Copy(inet, backup);
            inet.SetValue("AutoConfigURL", "http://127.0.0.1:" + Port + "/" + DateTime.Now.Ticks + ".pac");
            inet.SetValue("ProxyServer", "https=127.0.0.1:" + Port);
            inet.SetValue("ProxyOverride", "<local>;localhost;127.*;10.*;192.168.*");
            inet.SetValue("ProxyEnable", 1);
        }
        // Covers power loss: the next sign-in restores the settings unless the app is running.
        using (var once = Registry.CurrentUser.CreateSubKey(RunKey + "Once"))
            once.SetValue(Name, "\"" + Application.ExecutablePath + "\" --restore");
        NotifyProxyChange();
    }

    static void ProxyOff()
    {
        using (var inet = Registry.CurrentUser.CreateSubKey(InetKey))
        using (var backup = Registry.CurrentUser.OpenSubKey(BackupKey))
        {
            // Skip the restore if someone else changed the proxy in the meantime.
            if (backup != null && IsOurs(inet)) Copy(backup, inet);
        }
        Registry.CurrentUser.DeleteSubKeyTree(BackupKey, false);
        using (var once = Registry.CurrentUser.CreateSubKey(RunKey + "Once"))
            once.DeleteValue(Name, false);
        NotifyProxyChange();
    }

    // Store apps may not connect to 127.0.0.1, so they have to go direct. Their PAC file is
    // fetched by a Windows service, which is how they are told apart from browsers.
    static string Pac(string request)
    {
        return @"function FindProxyForURL(url, host) {
    if (!/^(https|wss):/.test(url) || isPlainHostName(host) || /^(127|10|192\.168)\.[\d.]+$/.test(host)) return 'DIRECT';
    return '" + (request.Contains("WinHttp-Autoproxy") ? "" : "PROXY 127.0.0.1:" + Port + "; ") + @"DIRECT';
}";
    }

    static void Copy(RegistryKey from, RegistryKey to)
    {
        foreach (var v in ProxyValues)
        {
            object value = from.GetValue(v);
            if (value == null) to.DeleteValue(v, false); else to.SetValue(v, value);
        }
    }

    static void NotifyProxyChange()
    {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); // INTERNET_OPTION_SETTINGS_CHANGED
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); // INTERNET_OPTION_REFRESH
    }

    static void Restore(string[] args)
    {
        if (args.Length > 1)
        {
            try { Process.GetProcessById(int.Parse(args[1])).WaitForExit(); }
            catch (ArgumentException) { } // already gone
        }
        Mutex running;
        if (Mutex.TryOpenExisting(Name, out running)) running.Dispose(); else ProxyOff();
    }

    static bool Autostart
    {
        get { using (var k = Registry.CurrentUser.CreateSubKey(RunKey)) return k.GetValue(Name) != null; }
        set
        {
            using (var k = Registry.CurrentUser.CreateSubKey(RunKey))
                if (value) k.SetValue(Name, "\"" + Application.ExecutablePath + "\" --autostart"); else k.DeleteValue(Name, false);
        }
    }

    // --------------------------------------------------------------- proxy

    static async Task Accept(TcpListener listener)
    {
        while (true)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(); }
            catch (SocketException) { continue; } // client gave up before we accepted it
            var ignored = Serve(client);
        }
    }

    static async Task Serve(TcpClient client)
    {
        Attempt server = null;
        try
        {
            Tune(client);
            var c = client.GetStream();
            string request = await ReadRequest(c);
            if (Regex.IsMatch(request, @"^GET /\d+\.pac "))
            {
                string pac = Pac(request);
                await Reply(c, "200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nConnection: close" +
                               "\r\nContent-Length: " + pac.Length, pac);
                return;
            }
            var m = Regex.Match(request, @"^CONNECT \[?([^\s\]]+?)\]?:(\d+) HTTP/1");
            if (!m.Success) { await Reply(c, "405 Method Not Allowed"); return; }

            string host = m.Groups[1].Value.ToLowerInvariant();
            int port = int.Parse(m.Groups[2].Value);
            server = await Attempt.Open(host, port);
            if (server == null) { await Reply(c, "502 Bad Gateway"); return; }
            await Reply(c, "200 Connection established");

            // In some protocols the server speaks first. Those are relayed untouched.
            var fromClient = ReadFirst(c);
            if (await Task.WhenAny(fromClient, server.First) == fromClient && IsHandshake(await fromClient))
            {
                server = await Handshake(server, host, port, await fromClient);
                fromClient = null;
            }

            Task up = Upload(fromClient, c, server), down = Download(server, c);
            // The client may stop sending first and still wait for the rest of the answer.
            if (await Task.WhenAny(up, down) == up && up.Status == TaskStatus.RanToCompletion) await down;
        }
        catch (Exception) { } // a broken connection only concerns its two ends
        finally
        {
            client.Close();
            if (server != null) server.Close();
        }
    }

    static async Task Upload(Task<byte[]> first, NetworkStream c, Attempt server)
    {
        if (first != null)
        {
            var data = await first;
            await server.Stream.WriteAsync(data, 0, data.Length);
        }
        await c.CopyToAsync(server.Stream, 16384);
        server.Client.Client.Shutdown(SocketShutdown.Send);
    }

    static async Task Download(Attempt server, NetworkStream c)
    {
        await c.WriteAsync(server.Buffer, 0, await server.First);
        await server.Stream.CopyToAsync(c, 16384);
    }

    // First bytes from the client. A TLS handshake record is collected whole.
    static async Task<byte[]> ReadFirst(NetworkStream c)
    {
        var buf = new byte[5 + 16640];
        int n = 0, need = 5, got;
        while (n < need && (got = await c.ReadAsync(buf, n, buf.Length - n)) > 0)
        {
            n += got;
            if (buf[0] != 0x16) break;
            if (n >= 5) need = Math.Min(buf.Length, 5 + (buf[3] << 8 | buf[4]));
        }
        Array.Resize(ref buf, n);
        return buf;
    }

    static bool IsHandshake(byte[] b)
    {
        return b.Length > 5 && b[0] == 0x16 && b.Length >= 5 + (b[3] << 8 | b[4]);
    }

    // ------------------------------------------------------- blocked or not

    // Many banks and government sites reject a split ClientHello, so it is only used where
    // the normal one gets no answer. These are known to be blocked; others are learned.
    static readonly string[] Blocked = { "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
                                         "discord.media", "roblox.com" };
    static readonly ConcurrentDictionary<string, bool> Learned = new ConcurrentDictionary<string, bool>();

    static bool SplitFirst(string host)
    {
        bool split;
        if (Learned.TryGetValue(host, out split)) return split;
        return Blocked.Any(b => host == b || host.EndsWith("." + b));
    }

    // One connection to the server, with the first read already waiting.
    class Attempt
    {
        public TcpClient Client;
        public NetworkStream Stream;
        public byte[] Buffer = new byte[16384];
        public Task<int> First;

        public static async Task<Attempt> Open(string host, int port)
        {
            var t = await Connect(host, port);
            if (t == null) return null;
            Tune(t);
            var a = new Attempt { Client = t, Stream = t.GetStream() };
            a.First = a.Stream.ReadAsync(a.Buffer, 0, a.Buffer.Length);
            return a;
        }

        public async Task Send(byte[] data)
        {
            try { await Stream.WriteAsync(data, 0, data.Length); }
            catch (IOException) { } // First fails too, and that is what gets checked
        }

        public bool Replied { get { return First.Status == TaskStatus.RanToCompletion && First.Result > 0; } }
        public bool Accepted { get { return Replied && Buffer[0] == 0x16; } } // not a TLS alert
        public void Close() { Client.Close(); }
    }

    // Sends the ClientHello one way. If that is refused or stays unanswered for a second, a
    // second connection tries the other way, and the first real answer wins.
    static async Task<Attempt> Handshake(Attempt a, string host, int port, byte[] hello)
    {
        bool split = SplitFirst(host);
        await a.Send(split ? SplitHello(hello) : hello);
        await Task.WhenAny(a.First, Task.Delay(1000));
        if (a.Accepted) return a;

        var b = await Attempt.Open(host, port);
        if (b == null) return a;
        await b.Send(split ? hello : SplitHello(hello));

        Task timeout = Task.Delay(15000);
        await Task.WhenAny(a.First, b.First, timeout);
        if (!a.Accepted && !b.Accepted)
            await Task.WhenAny(a.First.IsCompleted ? b.First : a.First, timeout);

        bool useB = b.Accepted && !a.Accepted || b.Replied && !a.Replied;
        if (b.Accepted && useB) Learned[host] = !split;
        (useB ? a : b).Close();
        return useB ? b : a;
    }

    // One TLS record in, three out: cut after the first byte and in the middle of the hostname.
    static byte[] SplitHello(byte[] rec)
    {
        int end = (rec[3] << 8 | rec[4]), sni = SniMiddle(rec) - 5;
        var cuts = new[] { 0, 1, sni, end }.Where(x => x >= 0 && x <= end).Distinct().OrderBy(x => x).ToArray();
        var o = new MemoryStream();
        for (int i = 0; i + 1 < cuts.Length; i++)
        {
            int size = cuts[i + 1] - cuts[i];
            o.Write(rec, 0, 3);
            o.WriteByte((byte)(size >> 8));
            o.WriteByte((byte)size);
            o.Write(rec, 5 + cuts[i], size);
        }
        o.Write(rec, 5 + end, rec.Length - 5 - end); // anything after the first record
        return o.ToArray();
    }

    // Offset of the middle of the hostname in a ClientHello record, or 0 if there is none.
    static int SniMiddle(byte[] b)
    {
        try
        {
            int p = 43;                          // record 5, handshake 4, version 2, random 32
            p += 1 + b[p];                       // session id
            p += 2 + (b[p] << 8 | b[p + 1]);     // cipher suites
            p += 1 + b[p];                       // compression methods
            p += 2;                              // extensions length
            while (p + 9 < b.Length)
            {
                int type = b[p] << 8 | b[p + 1], size = b[p + 2] << 8 | b[p + 3];
                if (type == 0) return p + 9 + (b[p + 7] << 8 | b[p + 8]) / 2;
                p += 4 + size;
            }
        }
        catch (IndexOutOfRangeException) { }
        return 0;
    }

    static void Tune(TcpClient t)
    {
        t.NoDelay = true;
        t.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
    }

    static async Task<string> ReadRequest(NetworkStream s)
    {
        var buf = new byte[16384];
        int n = 0, got;
        while (n < buf.Length && (got = await s.ReadAsync(buf, n, buf.Length - n)) > 0)
        {
            n += got;
            string text = Encoding.ASCII.GetString(buf, 0, n);
            if (text.EndsWith("\r\n\r\n")) return text;
        }
        return "";
    }

    static Task Reply(NetworkStream s, string status, string body = "")
    {
        var b = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + "\r\n\r\n" + body);
        return s.WriteAsync(b, 0, b.Length);
    }

    static async Task<TcpClient> Connect(string host, int port)
    {
        foreach (var ip in await Resolve(host))
        {
            var t = new TcpClient(ip.AddressFamily);
            var connect = t.ConnectAsync(ip, port);
            if (await Task.WhenAny(connect, Task.Delay(5000)) == connect && t.Connected) return t;
            t.Close();
        }
        return null;
    }

    // ----------------------------------------------------------------- DNS

    static readonly HttpClient Http = MakeHttp();
    static readonly ConcurrentDictionary<string, Tuple<DateTime, IPAddress[]>> Cache =
        new ConcurrentDictionary<string, Tuple<DateTime, IPAddress[]>>();

    static HttpClient MakeHttp()
    {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.DefaultConnectionLimit = 20;
        var h = new HttpClient(new HttpClientHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(3) };
        h.DefaultRequestHeaders.Add("Accept", "application/dns-json");
        return h;
    }

    // ISP DNS lies about blocked names, so public names are looked up with DNS over HTTPS.
    // The system resolver decides for LAN, VPN and hosts file names, and for ad blockers.
    static async Task<IPAddress[]> Resolve(string host)
    {
        IPAddress literal;
        if (IPAddress.TryParse(host, out literal)) return new[] { literal };

        Tuple<DateTime, IPAddress[]> hit;
        if (Cache.TryGetValue(host, out hit) && hit.Item1 > DateTime.UtcNow) return hit.Item2;

        var system = SystemDns(host);
        var secure = host.Contains(".") ? SecureDns(host) : Task.FromResult(new IPAddress[0]);
        await Task.WhenAny(system, Task.Delay(1000));
        bool local = system.IsCompleted && system.Result.Any(IsLocal) && !SplitFirst(host);
        IPAddress[] answer = local ? null : await secure;
        IPAddress[] ips = answer != null && answer.Length > 0 ? answer : await system;

        if (Cache.Count > 2000) Cache.Clear();
        // Without a secure answer the result may be a lie or the network may be down: ask again soon.
        Cache[host] = Tuple.Create(DateTime.UtcNow.AddSeconds(local || answer != null ? 300 : 5), ips);
        return ips;
    }

    static async Task<IPAddress[]> SystemDns(string host)
    {
        try { return (await Dns.GetHostAddressesAsync(host)).OrderBy(ip => ip.AddressFamily).ToArray(); }
        catch (Exception) { return new IPAddress[0]; } // no such name
    }

    // Empty if the name does not exist, null if no server could be asked.
    static async Task<IPAddress[]> SecureDns(string host)
    {
        foreach (var url in new[] { "https://1.1.1.1/dns-query?type=A&name=", "https://8.8.8.8/resolve?type=A&name=" })
        {
            try
            {
                string json = await Http.GetStringAsync(url + Uri.EscapeDataString(host));
                return Regex.Matches(json, "\"data\":\\s*\"(\\d+\\.\\d+\\.\\d+\\.\\d+)\"").Cast<Match>()
                    .Select(x => IPAddress.Parse(x.Groups[1].Value)).ToArray();
            }
            catch (Exception) { } // unreachable or too slow: try the next one
        }
        return null;
    }

    static bool IsLocal(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length == 16) return IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || (b[0] & 0xFE) == 0xFC;
        return b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] == 169 && b[1] == 254 || b[0] == 192 && b[1] == 168
            || b[0] == 172 && b[1] >= 16 && b[1] < 32 || b[0] == 100 && b[1] >= 64 && b[1] < 128;
    }
}
