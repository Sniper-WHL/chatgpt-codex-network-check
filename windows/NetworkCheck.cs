using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("ChatGPT 与 Codex 网络检测")]
[assembly: AssemblyDescription("检测当前 Windows 网络与代理到 ChatGPT 和 Codex 服务的连通性")]
[assembly: AssemblyProduct("ChatGPT 与 Codex 网络检测")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace OpenAiNetworkCheck
{
    public enum Verdict { Ready, AuthRequired, Limited, Failed, Unknown, Info }

    public sealed class Target
    {
        public string Id, Name, Url;
        public bool WebSocket;
        public Target(string id, string name, string url, bool ws)
        { Id = id; Name = name; Url = url; WebSocket = ws; }
    }

    public sealed class Route
    {
        public string Id, Name, Proxy, NoProxy;
        public bool System;
        public string Display { get { return System ? "Windows 当前代理 / 自动配置规则" : String.IsNullOrEmpty(Proxy) ? "无显式代理（仍可能经过 VPN / TUN）" : Helpers.SafeProxy(Proxy); } }
        public override string ToString() { return Name; }
    }

    public sealed class CheckResult
    {
        public string RouteId, RouteName, TargetId, TargetName, Url, Proxy, State, Detail;
        public int HttpCode, ExitCode;
        public long Milliseconds;
        public Verdict Verdict;
    }

    public sealed class Summary
    {
        public string Title, Detail;
        public Verdict Verdict;
        public Summary(string title, string detail, Verdict verdict)
        { Title = title; Detail = detail; Verdict = verdict; }
    }

    public sealed class RunReport
    {
        public DateTime Started, Finished;
        public int TimeoutSeconds;
        public bool Cancelled;
        public string NetworkInfo, ProxyInfo;
        public List<Route> Routes = new List<Route>();
        public List<CheckResult> Results = new List<CheckResult>();
        public Summary ChatGpt, CodexChatGpt, CodexApi;

        public string Text()
        {
            StringBuilder s = new StringBuilder();
            s.AppendLine("ChatGPT 与 Codex 网络检测报告  v1.0");
            s.AppendLine("检测时间：" + Started.ToString("yyyy-MM-dd HH:mm:ss zzz"));
            s.AppendLine("单项超时：" + TimeoutSeconds + " 秒；状态：" + (Cancelled ? "已取消（仅显示已完成项目）" : "完成"));
            s.AppendLine();
            s.AppendLine("ChatGPT：" + ChatGpt.Title); s.AppendLine(ChatGpt.Detail);
            s.AppendLine("Codex · ChatGPT 登录路径：" + CodexChatGpt.Title); s.AppendLine(CodexChatGpt.Detail);
            s.AppendLine("Codex · OpenAI API 路径：" + CodexApi.Title); s.AppendLine(CodexApi.Detail);
            s.AppendLine();
            s.AppendLine("本机网络：" + NetworkInfo);
            s.AppendLine("代理概况：" + ProxyInfo);
            foreach (Route r in Routes) s.AppendLine("测试路径：" + r.Name + "；" + r.Display);
            s.AppendLine();
            foreach (CheckResult r in Results.OrderBy(x => x.RouteName).ThenBy(x => x.TargetId))
            {
                s.AppendLine("[" + r.RouteName + "] " + r.TargetName + "：" + r.State + "；" + r.Milliseconds + " ms" + (r.HttpCode > 0 ? "；HTTP " + r.HttpCode : ""));
                s.AppendLine("  " + r.Detail);
                if (!String.IsNullOrEmpty(r.Url)) s.AppendLine("  地址：" + r.Url);
                if (!String.IsNullOrEmpty(r.Proxy)) s.AppendLine("  实际代理：" + r.Proxy);
            }
            s.AppendLine();
            foreach (string advice in Engine.Advice(this)) s.AppendLine("建议：" + advice);
            s.AppendLine();
            s.AppendLine("结果范围：仅检查标准 OpenAI 服务地址的网络与未登录响应，不验证账号、订阅、额度、模型权限、真实消息或完整流式会话。");
            s.AppendLine("HTTP 401 只有在响应明确要求认证时才视为服务入口可达；403、区域限制、验证码和 429 均不会判为正常可用。");
            s.AppendLine("自动模式分路径给出结论，不能用代理路径成功替代系统路径成功。应用内代理、自定义服务商 / 网关及浏览器扩展需另行核对。");
            s.AppendLine("本机 DNS 结果仅供参考，代理可在远端解析域名；DNS 失败不会直接否定代理 HTTPS 检测。");
            s.AppendLine("未读取或发送账号密码、API Key、浏览器 Cookie 或 Codex 登录令牌；仅本机读取代理配置。报告不包含响应正文和代理密码。");
            s.AppendLine("使用 Windows 内置 curl 或系统 HTTPS；保留正常证书校验。WebSocket 项目只探测入口，认证响应不能证明完整升级和长连接可用。");
            s.AppendLine("官方参考：https://learn.chatgpt.com/docs/auth");
            s.AppendLine("官方参考：https://developers.openai.com/siwc/token-sharing-open-source/codex-app-server");
            return s.ToString();
        }
    }

    internal static class Helpers
    {
        public static string ShortRoute(Route route)
        {
            if (route.System) return "系统路径";
            if (route.Id == "env-codex") return "环境变量 / Codex";
            if (route.Id == "env") return "环境变量路径";
            if (route.Id == "codex") return "Codex 配置路径";
            return route.Name;
        }
        public static string SafeProxy(string raw)
        {
            Uri u;
            if (!Uri.TryCreate(raw, UriKind.Absolute, out u)) return "代理地址格式不正确";
            return u.Scheme + "://" + (u.Host.Contains(":") ? "[" + u.Host + "]" : u.Host) + ":" + Port(u) + (!String.IsNullOrEmpty(u.UserInfo) ? "（认证信息已隐藏）" : "");
        }
        public static int Port(Uri u)
        {
            if (u.Port > 0) return u.Port;
            return u.Scheme.StartsWith("socks", StringComparison.OrdinalIgnoreCase) ? 1080 : u.Scheme == "https" ? 443 : 80;
        }
        public static string NormalizeProxy(string value)
        {
            value = (value ?? "").Trim().Trim('"', '\'');
            if (value.Length == 0) return "";
            if (!value.Contains("://")) value = "http://" + value;
            Uri u;
            if (!Uri.TryCreate(value, UriKind.Absolute, out u) || String.IsNullOrEmpty(u.Host) || !new[] { "http", "https", "socks4", "socks4a", "socks5", "socks5h" }.Contains(u.Scheme.ToLowerInvariant()))
                throw new ArgumentException("代理应为 http://地址:端口 或 socks5://地址:端口。");
            if ((u.AbsolutePath != "/" && u.AbsolutePath != "") || u.Query.Length > 0 || u.Fragment.Length > 0)
                throw new ArgumentException("代理地址不能包含路径、查询参数或片段。");
            return value;
        }
        public static string CurlQuote(string value)
        { return "\"" + (value ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", "") + "\""; }
        public static string EnvironmentValue(string name)
        {
            return Environment.GetEnvironmentVariable(name, EnvironmentVariableTarget.Process) ??
                Environment.GetEnvironmentVariable(name, EnvironmentVariableTarget.User) ??
                Environment.GetEnvironmentVariable(name, EnvironmentVariableTarget.Machine) ?? "";
        }
        public static bool Bypasses(string host, string noProxy)
        {
            foreach (string raw in (noProxy ?? "").Split(','))
            {
                string p = raw.Trim().ToLowerInvariant();
                if (p == "*") return true;
                if (p.StartsWith("*.")) p = p.Substring(1);
                if (p.StartsWith(".")) p = p.Substring(1);
                if (p.Length > 0 && (host.Equals(p, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + p, StringComparison.OrdinalIgnoreCase))) return true;
            }
            return false;
        }
        public static bool AllowedHost(string host)
        { return host == "chatgpt.com" || host.EndsWith(".chatgpt.com") || host == "openai.com" || host.EndsWith(".openai.com"); }
    }

    internal static class Configuration
    {
        public static List<Route> Routes(out string info)
        {
            List<Route> routes = new List<Route>();
            routes.Add(new Route { Id = "system", Name = "系统网络（浏览器参考）", System = true, Proxy = "", NoProxy = "" });
            List<string> facts = new List<string>();
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
                {
                    bool enabled = k != null && Convert.ToInt32(k.GetValue("ProxyEnable", 0)) == 1;
                    string pac = k == null ? "" : Convert.ToString(k.GetValue("AutoConfigURL", ""));
                    facts.Add("系统手动代理" + (enabled ? "已开启" : "未开启") + (!String.IsNullOrWhiteSpace(pac) ? "；已配置自动代理脚本" : ""));
                }
            }
            catch { facts.Add("系统代理设置读取失败"); }

            string proxy = Helpers.EnvironmentValue("HTTPS_PROXY");
            if (proxy.Length == 0) proxy = Helpers.EnvironmentValue("HTTP_PROXY");
            if (proxy.Length == 0) proxy = Helpers.EnvironmentValue("ALL_PROXY");
            if (proxy.Length > 0)
            {
                routes.Add(new Route { Id = "env", Name = "环境变量代理", Proxy = proxy, NoProxy = Helpers.EnvironmentValue("NO_PROXY") });
                facts.Add("环境变量代理：" + SafeValue(proxy));
            }
            else facts.Add("未配置环境变量代理");

            string codexHome = Helpers.EnvironmentValue("CODEX_HOME");
            if (codexHome.Length == 0) codexHome = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".codex");
            try
            {
                string file = Path.Combine(codexHome, ".env");
                Dictionary<string, string> values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (File.Exists(file) && new FileInfo(file).Length < 1024 * 1024)
                {
                    foreach (string line in File.ReadLines(file))
                    {
                        Match m = Regex.Match(line, @"^\s*(?:export\s+)?(HTTPS_PROXY|HTTP_PROXY|ALL_PROXY|NO_PROXY)\s*=\s*(.*)$", RegexOptions.IgnoreCase);
                        if (m.Success) values[m.Groups[1].Value] = m.Groups[2].Value.Trim().Trim('"', '\'');
                    }
                }
                string cp = new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY" }.Where(values.ContainsKey).Select(x => values[x]).FirstOrDefault(x => !String.IsNullOrEmpty(x));
                if (!String.IsNullOrEmpty(cp))
                {
                    string np = values.ContainsKey("NO_PROXY") ? values["NO_PROXY"] : "";
                    Route duplicate = routes.FirstOrDefault(x => !x.System && x.Proxy == cp && x.NoProxy == np);
                    if (duplicate != null) { duplicate.Name += " / Codex .env"; duplicate.Id = "env-codex"; }
                    else routes.Add(new Route { Id = "codex", Name = "Codex .env 代理（配置参考）", Proxy = cp, NoProxy = np });
                    facts.Add("Codex .env 代理：" + SafeValue(cp));
                }
                else facts.Add("Codex .env 未提供代理");
            }
            catch { facts.Add("Codex .env 代理读取失败"); }
            info = String.Join("；", facts.ToArray());
            return routes;
        }
        private static string SafeValue(string value)
        { try { return Helpers.SafeProxy(Helpers.NormalizeProxy(value)); } catch { return "已配置，格式待检查"; } }
    }

    internal static class Transport
    {
        public static readonly string CurlPath = FindCurl();
        private static string FindCurl()
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string p = Path.Combine(root, "System32", "curl.exe");
            if (File.Exists(p)) return p;
            p = Path.Combine(root, "Sysnative", "curl.exe");
            return File.Exists(p) ? p : "";
        }
        public static string ResolveProxy(Route route, Uri destination, CancellationToken token)
        {
            if (!route.System) return String.IsNullOrEmpty(route.Proxy) ? "" : Helpers.NormalizeProxy(route.Proxy);
            Task<string> resolve = Task.Run(delegate
            {
                IWebProxy p = WebRequest.GetSystemWebProxy();
                if (p == null || p.IsBypassed(destination)) return "";
                Uri u = p.GetProxy(destination);
                return u == null || u == destination ? "" : Helpers.NormalizeProxy(u.AbsoluteUri);
            });
            DateTime limit = DateTime.UtcNow.AddSeconds(7);
            while (!resolve.Wait(100))
            { token.ThrowIfCancellationRequested(); if (DateTime.UtcNow > limit) throw new TimeoutException("Windows 自动代理解析超时"); }
            return resolve.Result;
        }
        public static CheckResult Probe(Route route, Target target, int timeout, CancellationToken token)
        {
            CheckResult r = new CheckResult { RouteId = route.Id, RouteName = route.Name, TargetId = target.Id, TargetName = target.Name, Url = target.Url, Verdict = Verdict.Unknown };
            Stopwatch watch = Stopwatch.StartNew();
            try
            {
                token.ThrowIfCancellationRequested();
                string proxy = ResolveProxy(route, new Uri(target.Url), token);
                r.Proxy = proxy.Length == 0 ? "无显式代理" : Helpers.SafeProxy(proxy);
                if (!String.IsNullOrEmpty(route.NoProxy) && Helpers.Bypasses(new Uri(target.Url).Host, route.NoProxy)) r.Proxy = "NO_PROXY 规则：无显式代理";
                if (CurlPath.Length > 0) CurlProbe(r, route, target, proxy, timeout, token);
                else NativeProbe(r, route, target, proxy, timeout, token);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception e)
            {
                Exception inner = e is AggregateException ? ((AggregateException)e).Flatten().InnerExceptions[0] : e;
                r.Verdict = Verdict.Failed;
                r.State = "检测失败";
                r.Detail = inner is ArgumentException ? "代理地址格式不正确；请选择正确的 HTTP / SOCKS 代理地址。" : inner is TimeoutException ? "Windows 代理自动配置超时；检查系统自动代理脚本或改选直接 / 手动路径。" : "无法完成 HTTPS 检测（" + inner.GetType().Name + "）。";
            }
            watch.Stop();
            if (r.Milliseconds == 0) r.Milliseconds = watch.ElapsedMilliseconds;
            return r;
        }
        private static void CurlProbe(CheckResult r, Route route, Target target, string proxy, int timeout, CancellationToken token)
        {
            string folder = Path.Combine(Path.GetTempPath(), "OpenAiNetworkCheck-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                string bodyFile = Path.Combine(folder, "body.txt"), headersFile = Path.Combine(folder, "headers.txt"), configFile = Path.Combine(folder, "request.cfg");
                StringBuilder config = new StringBuilder();
                config.AppendLine("silent\nshow-error\ncompressed\ngloboff\nlocation");
                config.AppendLine("proto = \"=https\"\nproto-redir = \"=https\"\nmax-redirs = 5");
                config.AppendLine("connect-timeout = " + Math.Min(timeout, 7));
                config.AppendLine("max-time = " + timeout);
                config.AppendLine("max-filesize = 4194304");
                config.AppendLine("output = " + Helpers.CurlQuote(bodyFile));
                config.AppendLine("dump-header = " + Helpers.CurlQuote(headersFile));
                config.AppendLine("url = " + Helpers.CurlQuote(target.Url));
                config.AppendLine("user-agent = \"ChatGPTCodexNetworkCheck/1.0\"");
                config.AppendLine("proxy = " + Helpers.CurlQuote(proxy));
                config.AppendLine("noproxy = " + Helpers.CurlQuote(proxy.Length == 0 ? "*" : route.NoProxy ?? ""));
                config.AppendLine("write-out = \"__CHECK__%{http_code}|%{time_total}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{remote_ip}|%{url_effective}|%{ssl_verify_result}|%{http_connect}\"");
                if (target.WebSocket)
                {
                    config.AppendLine("http1.1");
                    config.AppendLine("header = \"Connection: Upgrade\"\nheader = \"Upgrade: websocket\"\nheader = \"Sec-WebSocket-Version: 13\"");
                    config.AppendLine("header = \"Sec-WebSocket-Key: " + Convert.ToBase64String(Guid.NewGuid().ToByteArray()) + "\"");
                }
                File.WriteAllText(configFile, config.ToString(), new UTF8Encoding(false));
                using (Process p = new Process())
                {
                    p.StartInfo = new ProcessStartInfo(CurlPath, "--disable --config \"" + configFile + "\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                    p.Start();
                    Task<string> stdout = p.StandardOutput.ReadToEndAsync(), stderr = p.StandardError.ReadToEndAsync();
                    DateTime deadline = DateTime.UtcNow.AddSeconds(timeout + 4);
                    while (!p.WaitForExit(100))
                    {
                        if (token.IsCancellationRequested || DateTime.UtcNow > deadline)
                        {
                            try { p.Kill(); } catch { }
                            p.WaitForExit(2000);
                            token.ThrowIfCancellationRequested();
                            r.Verdict = Verdict.Failed; r.State = "连接超时"; r.Detail = "检测进程未在限定时间完成。"; return;
                        }
                    }
                    string output = stdout.GetAwaiter().GetResult();
                    stderr.GetAwaiter().GetResult();
                    r.ExitCode = p.ExitCode;
                    string[] values = output.Contains("__CHECK__") ? output.Substring(output.LastIndexOf("__CHECK__", StringComparison.Ordinal) + 9).Trim().Split('|') : new string[0];
                    if (values.Length >= 9)
                    {
                        int code; Int32.TryParse(values[0], out code); r.HttpCode = code;
                        double seconds; if (Double.TryParse(values[1], NumberStyles.Float, CultureInfo.InvariantCulture, out seconds)) r.Milliseconds = (long)(seconds * 1000);
                        Uri final; if (r.HttpCode > 0 && Uri.TryCreate(values[6], UriKind.Absolute, out final) && final.Host != new Uri(target.Url).Host && !Helpers.AllowedHost(final.Host.ToLowerInvariant()))
                        { r.Verdict = Verdict.Limited; r.State = "跳转到其他网站"; r.Detail = "响应跳转到了非 OpenAI 地址，可能需要网络门户登录；请用浏览器检查。"; return; }
                        int proxyCode; if (Int32.TryParse(values[8], out proxyCode) && proxyCode >= 400)
                        { r.Verdict = Verdict.Limited; r.State = proxyCode == 407 ? "代理需要认证" : "代理拒绝连接"; r.Detail = "代理 CONNECT 返回 HTTP " + proxyCode + "，尚未连接到目标服务。"; return; }
                    }
                    if (p.ExitCode != 0 && r.HttpCode != 101)
                    { SetCurlFailure(r, p.ExitCode); return; }
                    string body = File.Exists(bodyFile) ? ReadPrefix(bodyFile, 200000) : "";
                    string headers = File.Exists(headersFile) ? ReadPrefix(headersFile, 100000) : "";
                    Classify(r, target, body, headers);
                }
            }
            finally
            {
                foreach (string f in new[] { "body.txt", "headers.txt", "request.cfg" })
                { try { File.Delete(Path.Combine(folder, f)); } catch { } }
                try { Directory.Delete(folder, false); } catch { }
            }
        }
        private static string ReadPrefix(string path, int limit)
        { using (StreamReader reader = new StreamReader(path)) { char[] buffer = new char[limit]; int n = reader.ReadBlock(buffer, 0, buffer.Length); return new string(buffer, 0, n); } }
        private static void SetCurlFailure(CheckResult r, int code)
        {
            r.Verdict = Verdict.Failed;
            switch (code)
            {
                case 5: r.State = "代理域名解析失败"; r.Detail = "无法解析代理地址；核对代理主机名称和 DNS。"; break;
                case 6: r.State = "域名解析失败"; r.Detail = "当前检测路径无法解析目标域名；核对 DNS 或代理的域名解析方式。"; break;
                case 7: r.State = "连接失败"; r.Detail = "无法建立连接；检查代理端口是否监听、路由及防火墙。"; break;
                case 28: r.State = "连接超时"; r.Detail = "DNS、连接、TLS 或响应超时；可更换网络 / 代理路径，或增加单项超时后重试。"; break;
                case 35: case 60: case 77: case 83: r.State = "TLS / 证书失败"; r.Detail = "HTTPS 安全连接失败；检查系统时间、证书链及网络拦截。本程序没有关闭证书校验。"; break;
                case 56: r.State = "连接被中断"; r.Detail = "代理或远端重置 / 中断连接；检查代理规则及当前线路。"; break;
                case 97: r.State = "代理握手失败"; r.Detail = "SOCKS / HTTP 代理无法完成握手；核对代理类型、端口和认证。"; break;
                case 63: r.State = "响应超出检测上限"; r.Verdict = Verdict.Unknown; r.Detail = "收到响应，但正文过大；请用浏览器确认页面。"; break;
                default: r.State = "网络请求失败"; r.Detail = "HTTPS 检测未完成，错误编号 " + code + "。"; break;
            }
        }
        private static void NativeProbe(CheckResult r, Route route, Target target, string proxy, int timeout, CancellationToken token)
        {
            if (target.WebSocket)
            { r.Verdict = Verdict.Unknown; r.State = "未检测流式入口"; r.Detail = "未找到 Windows 内置 curl；本次仅运行 HTTPS 检测。"; return; }
            if (proxy.Length > 0 && !proxy.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            { r.Verdict = Verdict.Unknown; r.State = "代理类型暂不支持"; r.Detail = "未找到 Windows 内置 curl；此回退方式仅支持 HTTP 代理。"; return; }
            HttpWebRequest request = (HttpWebRequest)WebRequest.Create(target.Url);
            request.Timeout = timeout * 1000; request.ReadWriteTimeout = timeout * 1000;
            request.UserAgent = "ChatGPTCodexNetworkCheck/1.0"; request.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            request.MaximumAutomaticRedirections = 5;
            request.Proxy = proxy.Length == 0 || Helpers.Bypasses(new Uri(target.Url).Host, route.NoProxy) ? null : new WebProxy(proxy);
            using (token.Register(request.Abort))
            {
                HttpWebResponse response = null;
                try { response = (HttpWebResponse)request.GetResponse(); }
                catch (WebException e)
                {
                    token.ThrowIfCancellationRequested();
                    response = e.Response as HttpWebResponse;
                    if (response == null)
                    {
                        r.Verdict = Verdict.Failed; r.State = "网络连接失败";
                        r.Detail = "HTTPS 请求未完成（" + e.Status + "）；检查 DNS、代理及安全连接。"; return;
                    }
                }
                using (response)
                {
                    r.HttpCode = (int)response.StatusCode;
                    if (!Helpers.AllowedHost(response.ResponseUri.Host.ToLowerInvariant()))
                    { r.Verdict = Verdict.Limited; r.State = "跳转到其他网站"; r.Detail = "目标响应跳转到非 OpenAI 网站；请确认网络门户。"; return; }
                    string body;
                    using (StreamReader reader = new StreamReader(response.GetResponseStream()))
                    { char[] b = new char[200000]; int n = reader.ReadBlock(b, 0, b.Length); body = new string(b, 0, n); }
                    Classify(r, target, body, response.Headers.ToString());
                }
            }
        }
        internal static void Classify(CheckResult r, Target target, string body, string headers)
        {
            string b = (body ?? "").ToLowerInvariant(), h = (headers ?? "").ToLowerInvariant();
            bool challenge = b.Contains("cf-chl-") || b.Contains("just a moment") || b.Contains("verify you are human") || h.Contains("cf-mitigated: challenge");
            bool region = b.Contains("unsupported_country") || b.Contains("unsupported_region") || b.Contains("country, region, or territory not supported") || b.Contains("geo_blocked");
            bool policy = region || b.Contains("ip_not_authorized") || b.Contains("organization_deactivated") || b.Contains("account_deactivated");
            bool json = b.TrimStart().StartsWith("{") || b.TrimStart().StartsWith("[");
            if (policy)
            { r.Verdict = Verdict.Limited; r.State = region ? "服务地区限制" : "访问策略限制"; r.Detail = "服务已回应，但返回地区 / IP / 账号访问限制；不能据此判断可用。"; return; }
            if (challenge)
            { r.Verdict = Verdict.Limited; r.State = "需要浏览器验证"; r.Detail = "HTTPS 已到达服务的访问验证页面；请在浏览器完成验证后确认。自动检测不能断定实际会话可用。"; return; }
            if (r.HttpCode == 101 && target.WebSocket)
            { r.Verdict = Verdict.Ready; r.State = "流式入口已升级"; r.Detail = "收到 WebSocket 升级响应；未发送消息，也未验证持续会话。"; return; }
            if (r.HttpCode == 401 && target.Id != "chatgpt" && target.Id != "codex-web" && json &&
                (b.Contains("bearer") || b.Contains("unauthorized") || b.Contains("authentication") || b.Contains("authorization") || b.Contains("not authenticated")))
            { r.Verdict = Verdict.AuthRequired; r.State = "入口可达，需登录"; r.Detail = target.WebSocket ? "流式请求到达认证入口（未带登录凭据）；尚未完成 WebSocket 升级，长连接能力待验证。" : "服务明确要求登录 / API 认证；说明认证入口网络可达，账号和模型使用权限待验证。"; return; }
            if (r.HttpCode >= 200 && r.HttpCode < 300)
            {
                bool expected = target.Id == "auth" ? json && b.Contains("issuer") && b.Contains("openai.com") :
                    target.Id == "api" ? json && b.Contains("data") && b.Contains("object") :
                    target.Id == "codex-backend" ? json && (b.Contains("models") || b.Contains("data")) :
                    target.WebSocket ? false : b.Contains("chatgpt") || b.Contains("codex");
                r.Verdict = expected ? Verdict.Ready : Verdict.Unknown;
                r.State = expected ? "HTTPS 入口正常" : "已响应，内容待确认";
                r.Detail = expected ? "安全连接成功，收到预期服务内容；未验证登录后的消息 / 任务。" : "收到成功状态，但内容不足以确认目标服务；请用浏览器确认。";
                return;
            }
            if (r.HttpCode == 403)
            { r.Verdict = Verdict.Limited; r.State = "访问被拒绝"; r.Detail = "服务返回 HTTP 403；可能涉及访问验证、线路 IP、地区或访问策略。网络已回应，但不能确认可正常使用。"; return; }
            if (r.HttpCode == 407)
            { r.Verdict = Verdict.Limited; r.State = "代理需要认证"; r.Detail = "代理要求身份验证；目标服务连通性尚未确认。"; return; }
            if (r.HttpCode == 429)
            { r.Verdict = Verdict.Limited; r.State = "请求受到限制"; r.Detail = "收到 HTTP 429；稍后重试或核对服务限流 / 额度。未登录检测不能区分账号额度。"; return; }
            if (r.HttpCode >= 500)
            { r.Verdict = Verdict.Limited; r.State = "服务 / 网关异常"; r.Detail = "HTTP " + r.HttpCode + "；网络已有响应，但服务或中间网关异常。请稍后重试。"; return; }
            r.Verdict = Verdict.Unknown; r.State = "已响应，结果待确认";
            r.Detail = "收到 HTTP " + r.HttpCode + "；可能是接口变更 / 请求方式不匹配 / 认证限制，不能把它当成正常可用。";
        }
    }

    internal static class Engine
    {
        public static List<Target> Targets(bool streaming)
        {
            List<Target> targets = new List<Target> {
                new Target("chatgpt", "ChatGPT 网页", "https://chatgpt.com/", false),
                new Target("auth", "OpenAI 登录入口", "https://auth.openai.com/.well-known/openid-configuration", false),
                new Target("codex-web", "Codex 网页", "https://chatgpt.com/codex", false),
                new Target("codex-backend", "Codex 标准后端入口", "https://chatgpt.com/backend-api/codex/models?client_version=0.0.0", false),
                new Target("api", "OpenAI API 认证入口", "https://api.openai.com/v1/models", false)
            };
            if (streaming)
            {
                targets.Add(new Target("codex-ws", "Codex 流式入口（附加）", "https://chatgpt.com/backend-api/codex/responses", true));
                targets.Add(new Target("api-ws", "API 流式入口（附加）", "https://api.openai.com/v1/responses", true));
            }
            return targets;
        }
        public static async Task<RunReport> Run(List<Route> routes, string proxyInfo, int timeout, bool streaming, Action<CheckResult> progress, CancellationToken token)
        {
            RunReport report = new RunReport { Started = DateTime.Now, TimeoutSeconds = timeout, ProxyInfo = proxyInfo, Routes = routes, NetworkInfo = System.Net.NetworkInformation.NetworkInterface.GetIsNetworkAvailable() ? "存在已连接的网络接口" : "未检测到活动网络接口" };
            List<Task> jobs = new List<Task>();
            SemaphoreSlim gate = new SemaphoreSlim(4);
            object sync = new object();
            Action<CheckResult> record = delegate(CheckResult r) { lock (sync) report.Results.Add(r); if (progress != null) progress(r); };
            foreach (string host in new[] { "chatgpt.com", "auth.openai.com", "api.openai.com" })
            {
                string capturedHost = host;
                jobs.Add(Task.Run(async delegate
                {
                    token.ThrowIfCancellationRequested();
                    Stopwatch watch = Stopwatch.StartNew();
                    CheckResult r = new CheckResult { RouteId = "local", RouteName = "本机 DNS（参考）", TargetId = "dns-" + capturedHost, TargetName = capturedHost, Verdict = Verdict.Info };
                    try
                    {
                        Task<IPAddress[]> dns = Dns.GetHostAddressesAsync(capturedHost);
                        Task delay = Task.Delay(Math.Min(timeout, 5) * 1000, token);
                        if (await Task.WhenAny(dns, delay) != dns) { token.ThrowIfCancellationRequested(); r.State = "DNS 解析超时"; r.Detail = "本机 DNS 超时；代理可使用远端 DNS，最终以路径 HTTPS 检测为准。"; }
                        else { IPAddress[] ips = await dns; r.State = "域名解析成功"; r.Detail = String.Join("，", ips.Take(4).Select(x => x.ToString()).ToArray()) + "（本机 DNS；代理路径不依赖此结果）"; }
                    }
                    catch (OperationCanceledException) { throw; }
                    catch { r.State = "本机 DNS 失败"; r.Detail = "仅本机解析失败；若使用远端解析的代理，HTTPS 仍可能成功。"; }
                    r.Milliseconds = watch.ElapsedMilliseconds; record(r);
                }, token));
            }
            foreach (Route route in routes)
            {
                Route capturedRoute = route;
                if (!route.System && !String.IsNullOrEmpty(route.Proxy))
                    jobs.Add(Task.Run(delegate { record(CheckProxy(capturedRoute, timeout, token)); }, token));
                foreach (Target target in Targets(streaming))
                {
                    Target capturedTarget = target;
                    jobs.Add(Task.Run(async delegate
                    {
                        await gate.WaitAsync(token);
                        try { token.ThrowIfCancellationRequested(); record(Transport.Probe(capturedRoute, capturedTarget, timeout, token)); }
                        finally { gate.Release(); }
                    }, token));
                }
            }
            try { await Task.WhenAll(jobs); }
            catch (OperationCanceledException) { report.Cancelled = true; }
            finally { gate.Dispose(); }
            report.Finished = DateTime.Now;
            report.ChatGpt = Summarize(report, new[] { "chatgpt", "auth" }, "ChatGPT");
            report.CodexChatGpt = Summarize(report, new[] { "codex-backend", "auth" }, "Codex");
            report.CodexApi = Summarize(report, new[] { "api" }, "OpenAI API");
            return report;
        }
        private static CheckResult CheckProxy(Route route, int timeout, CancellationToken token)
        {
            CheckResult r = new CheckResult { RouteId = route.Id, RouteName = route.Name, TargetId = "proxy-port", TargetName = "代理端口", Verdict = Verdict.Info };
            Stopwatch watch = Stopwatch.StartNew();
            try
            {
                Uri u = new Uri(Helpers.NormalizeProxy(route.Proxy)); r.Proxy = Helpers.SafeProxy(route.Proxy);
                using (TcpClient client = new TcpClient())
                {
                    Task connection = client.ConnectAsync(u.Host, Helpers.Port(u));
                    DateTime limit = DateTime.UtcNow.AddSeconds(Math.Min(timeout, 4));
                    while (!connection.Wait(100)) { token.ThrowIfCancellationRequested(); if (DateTime.UtcNow > limit) throw new TimeoutException(); }
                    connection.GetAwaiter().GetResult();
                    r.State = "代理端口可连接"; r.Detail = "TCP 连接成功；代理转发能力以各服务 HTTPS 结果为准。";
                }
            }
            catch (OperationCanceledException) { throw; }
            catch { r.State = "代理端口连接失败"; r.Detail = "代理未监听、地址格式不正确或不可达；检查代理软件。"; }
            r.Milliseconds = watch.ElapsedMilliseconds; return r;
        }
        internal static Summary Summarize(RunReport report, string[] core, string name)
        {
            List<string> routeFacts = new List<string>(); bool allGood = report.Routes.Count > 0, anyGood = false, anyLimited = false, anyFailed = false;
            foreach (Route route in report.Routes)
            {
                List<CheckResult> relevant = report.Results.Where(x => x.RouteId == route.Id && core.Contains(x.TargetId)).ToList();
                bool good = core.All(id => relevant.Any(x => x.TargetId == id && (x.Verdict == Verdict.Ready || x.Verdict == Verdict.AuthRequired)));
                bool failed = relevant.Any(x => x.Verdict == Verdict.Failed), limited = relevant.Any(x => x.Verdict == Verdict.Limited);
                allGood &= good; anyGood |= good; anyFailed |= failed; anyLimited |= limited;
                string state = good ? "入口可达 · 使用待验证" : failed ? "连接失败 / 超时" : limited ? "访问受限 / 需验证" : "尚无法确认";
                routeFacts.Add(Helpers.ShortRoute(route) + "：" + state);
            }
            string title = allGood ? "网络入口可达" : anyGood ? "部分路径可达" : anyLimited ? "有响应，需进一步验证" : anyFailed ? "当前测试路径连接失败" : "尚无法确认";
            if (report.Cancelled) title = "检测已取消 · " + title;
            return new Summary(title, String.Join("\r\n", routeFacts.ToArray()), allGood ? Verdict.Ready : anyGood || anyLimited ? Verdict.Limited : anyFailed ? Verdict.Failed : Verdict.Unknown);
        }
        public static List<string> Advice(RunReport report)
        {
            List<string> advice = new List<string>();
            if (report.Results.Any(x => x.State == "需要浏览器验证" || x.HttpCode == 403)) advice.Add("自动请求遇到访问验证 / 403。点击“打开 ChatGPT”或“打开 Codex”在浏览器确认；浏览器会话与检测器的未登录请求可能不同。");
            if (report.Results.Any(x => x.Verdict == Verdict.Failed)) advice.Add("检查失败路径的网络 / 代理是否正常；更换网络或代理线路后，再点击“重新检测”。");
            bool sysFailed = report.Results.Any(x => x.RouteId == "system" && x.Verdict == Verdict.Failed && new[] { "chatgpt", "api", "codex-backend" }.Contains(x.TargetId));
            bool proxyGood = report.Results.Any(x => x.RouteId != "system" && x.RouteId != "local" && (x.Verdict == Verdict.Ready || x.Verdict == Verdict.AuthRequired));
            if (sysFailed && proxyGood) advice.Add("系统路径与代理路径结果不同。浏览器、Codex 和终端可能使用不同的代理设置；请核对实际使用路径。");
            if (report.Results.Any(x => x.Verdict == Verdict.AuthRequired)) advice.Add("“入口可达，需登录”表示收到了明确的认证响应。请在 ChatGPT / Codex 登录后发送一条消息或运行一个任务确认实际使用。");
            if (report.Results.Any(x => x.TargetId.EndsWith("-ws") && x.Verdict != Verdict.Ready)) advice.Add("流式入口未完成 WebSocket 升级；未带登录凭据时这是常见情况。本次不能确认长连接稳定性。");
            if (advice.Count == 0) advice.Add("网络检查已完成。登录后发送消息 / 运行任务，可进一步确认账号及完整服务能力。");
            return advice;
        }
    }

    internal sealed class StatusCard : Panel
    {
        private Label title, state, detail;
        public StatusCard(string caption)
        {
            BackColor = Color.White; Padding = new Padding(18);
            title = new Label { Text = caption, Dock = DockStyle.Top, Height = 30, Font = new Font("Microsoft YaHei UI", 11, FontStyle.Bold), ForeColor = Color.FromArgb(60, 77, 101) };
            state = new Label { Text = "等待检测", Dock = DockStyle.Top, Height = 45, Font = new Font("Microsoft YaHei UI", 18, FontStyle.Bold), ForeColor = Color.FromArgb(103, 118, 142), AutoEllipsis = true };
            detail = new Label { Text = "打开程序后自动检测当前网络。", Dock = DockStyle.Fill, Font = new Font("Microsoft YaHei UI", 9), ForeColor = Color.FromArgb(91, 107, 130), AutoEllipsis = true };
            Controls.Add(detail); Controls.Add(state); Controls.Add(title);
        }
        public void Set(Summary summary)
        {
            state.Text = summary.Title; state.ForeColor = MainForm.ColorFor(summary.Verdict); detail.Text = summary.Detail;
        }
    }

    internal sealed class ModeSelector : Button
    {
        private readonly string[] choices = { "自动：系统 + 已配置代理", "仅系统网络（浏览器参考）", "仅直接连接", "仅环境变量代理", "仅 Codex .env 代理", "手动代理" };
        private int selected;
        public event EventHandler SelectedIndexChanged;
        public int SelectedIndex
        {
            get { return selected; }
            set { selected = value; Text = choices[value] + "  ▾"; if (SelectedIndexChanged != null) SelectedIndexChanged(this, EventArgs.Empty); }
        }
        public ModeSelector()
        {
            TextAlign = ContentAlignment.MiddleLeft; FlatStyle = FlatStyle.Flat; BackColor = Color.White; Height = 29; SelectedIndex = 0;
            Click += delegate
            {
                ContextMenuStrip menu = new ContextMenuStrip { Font = Font };
                for (int i = 0; i < choices.Length; i++)
                {
                    int index = i;
                    ToolStripMenuItem item = new ToolStripMenuItem(choices[i]) { Checked = i == selected };
                    item.Click += delegate { SelectedIndex = index; }; menu.Items.Add(item);
                }
                menu.Closed += delegate { menu.Dispose(); };
                menu.Show(this, new Point(0, Height));
            };
        }
    }

    internal sealed class MainForm : Form
    {
        private ModeSelector mode;
        private TextBox manual;
        private NumericUpDown timeout;
        private CheckBox streaming;
        private Button start, cancel, copy, save;
        private Label proxyInfo, status;
        private ProgressBar progress;
        private DataGridView table;
        private StatusCard chatCard, codexCard, apiCard;
        private CancellationTokenSource cancellation;
        private RunReport last;
        private string previewPath;
        private bool smoke;

        public MainForm(string preview, bool smokeMode)
        {
            previewPath = preview; smoke = smokeMode;
            Text = "ChatGPT 与 Codex 网络检测";
            Font = new Font("Microsoft YaHei UI", 9F); BackColor = Color.FromArgb(242, 246, 251);
            ClientSize = new Size(1160, 820); MinimumSize = new Size(1020, 730); StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Dpi;
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            BuildUi();
            FormClosing += delegate { if (cancellation != null) cancellation.Cancel(); };
            Shown += async delegate
            {
                if (smoke)
                {
                    using (Bitmap bitmap = new Bitmap(Width, Height)) { DrawToBitmap(bitmap, new Rectangle(0, 0, Width, Height)); bitmap.Save(previewPath); }
                    Close(); return;
                }
                await StartCheck();
                if (!String.IsNullOrEmpty(previewPath))
                {
                    using (Bitmap bitmap = new Bitmap(Width, Height)) { DrawToBitmap(bitmap, new Rectangle(0, 0, Width, Height)); bitmap.Save(previewPath); }
                    File.WriteAllText(Path.ChangeExtension(previewPath, ".txt"), last.Text(), new UTF8Encoding(true));
                    Close();
                }
            };
        }
        private void BuildUi()
        {
            TableLayoutPanel root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 8, Padding = new Padding(22), BackColor = BackColor };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            foreach (float h in new float[] { 82, 54, 58, 186, 42 }) root.RowStyles.Add(new RowStyle(SizeType.Absolute, h));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); root.RowStyles.Add(new RowStyle(SizeType.Absolute, 52)); root.RowStyles.Add(new RowStyle(SizeType.Absolute, 51));
            Panel header = new Panel { Dock = DockStyle.Fill, BackColor = Color.FromArgb(21, 42, 73), Padding = new Padding(18, 9, 12, 7) };
            header.Controls.Add(new Label { Text = "ChatGPT / Codex  网络检测", Dock = DockStyle.Fill, ForeColor = Color.White, Font = new Font("Microsoft YaHei UI", 21, FontStyle.Bold) });
            header.Controls.Add(new Label { Text = "检查标准服务入口、登录连接和代理路径 · 不需要输入账号或密钥", Dock = DockStyle.Bottom, Height = 24, ForeColor = Color.FromArgb(189, 206, 230), Font = new Font("Microsoft YaHei UI", 9F) });
            root.Controls.Add(header, 0, 0);

            FlowLayoutPanel options = new FlowLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(0, 12, 0, 0), WrapContents = false };
            options.Controls.Add(new Label { Text = "检测路径", Width = 67, Height = 30, TextAlign = ContentAlignment.MiddleLeft });
            mode = new ModeSelector { Width = 257 };
            options.Controls.Add(mode);
            manual = new TextBox { Width = 249, Enabled = false, Text = "http://127.0.0.1:7890" }; options.Controls.Add(manual);
            options.Controls.Add(new Label { Text = "超时", Width = 36, Height = 30, TextAlign = ContentAlignment.MiddleLeft });
            timeout = new NumericUpDown { Width = 52, Minimum = 5, Maximum = 30, Value = 12 }; options.Controls.Add(timeout);
            options.Controls.Add(new Label { Text = "秒 / 项", Width = 60, Height = 30, TextAlign = ContentAlignment.MiddleLeft });
            streaming = new CheckBox { Text = "检测流式入口", Checked = true, Width = 139, Height = 30 }; options.Controls.Add(streaming);
            root.Controls.Add(options, 0, 1);
            mode.SelectedIndexChanged += delegate { manual.Enabled = mode.SelectedIndex == 5; };

            proxyInfo = new Label { Dock = DockStyle.Fill, Padding = new Padding(2, 4, 2, 3), ForeColor = Color.FromArgb(91, 107, 130), AutoEllipsis = true };
            root.Controls.Add(proxyInfo, 0, 2);

            TableLayoutPanel cards = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 1, Margin = new Padding(0) };
            for (int i = 0; i < 3; i++) cards.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F / 3));
            chatCard = new StatusCard("CHATGPT · 网页与登录"); codexCard = new StatusCard("CODEX · ChatGPT 登录路径"); apiCard = new StatusCard("CODEX · OpenAI API 路径");
            foreach (StatusCard card in new[] { chatCard, codexCard, apiCard }) { card.Dock = DockStyle.Fill; card.Margin = new Padding(0, 0, 10, 0); }
            apiCard.Margin = new Padding(0); cards.Controls.Add(chatCard, 0, 0); cards.Controls.Add(codexCard, 1, 0); cards.Controls.Add(apiCard, 2, 0); root.Controls.Add(cards, 0, 3);

            status = new Label { Text = "准备检测", Dock = DockStyle.Fill, ForeColor = Color.FromArgb(40, 59, 84), TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true }; root.Controls.Add(status, 0, 4);
            table = new DataGridView { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false, AllowUserToResizeRows = false, RowHeadersVisible = false, BackgroundColor = Color.White, BorderStyle = BorderStyle.None, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None, SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false, EnableHeadersVisualStyles = false, AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells };
            table.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(228, 236, 247); table.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(39, 58, 83);
            table.ColumnHeadersDefaultCellStyle.Font = new Font("Microsoft YaHei UI", 9, FontStyle.Bold); table.ColumnHeadersHeight = 37;
            table.DefaultCellStyle.SelectionBackColor = Color.FromArgb(221, 233, 249); table.DefaultCellStyle.SelectionForeColor = Color.FromArgb(26, 44, 67);
            table.DefaultCellStyle.Padding = new Padding(5, 6, 5, 6); table.DefaultCellStyle.WrapMode = DataGridViewTriState.True; table.GridColor = Color.FromArgb(235, 239, 246);
            foreach (string name in new[] { "路径", "检测项目", "结果", "耗时", "HTTP", "说明" }) table.Columns.Add(name, name);
            float[] weights = { 16, 17, 16, 8, 6, 37 }; for (int i = 0; i < 6; i++) { table.Columns[i].FillWeight = weights[i]; table.Columns[i].SortMode = DataGridViewColumnSortMode.NotSortable; }
            table.SizeChanged += delegate
            {
                int available = Math.Max(650, table.ClientSize.Width - SystemInformation.VerticalScrollBarWidth - 3);
                for (int i = 0; i < 6; i++) table.Columns[i].Width = (int)(available * weights[i] / 100F);
            };
            root.Controls.Add(table, 0, 5);

            FlowLayoutPanel buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(0, 10, 0, 0), WrapContents = false };
            start = Button("重新检测", 114, true); start.Click += async delegate { await StartCheck(); };
            cancel = Button("取消", 78, false); cancel.Enabled = false; cancel.Click += delegate { if (cancellation != null) cancellation.Cancel(); };
            copy = Button("复制报告", 111, false); copy.Enabled = false; copy.Click += delegate { try { Clipboard.SetText(last.Text()); status.Text = "检测报告已复制。"; } catch { MessageBox.Show("暂时无法访问剪贴板，请使用“保存报告”。", Text); } };
            save = Button("保存报告", 111, false); save.Enabled = false; save.Click += delegate { SaveReport(); };
            Button chat = Button("打开 ChatGPT", 143, false); chat.Click += delegate { OpenUrl("https://chatgpt.com/"); };
            Button codex = Button("打开 Codex", 129, false); codex.Click += delegate { OpenUrl("https://chatgpt.com/codex"); };
            foreach (Button b in new[] { start, cancel, copy, save, chat, codex }) buttons.Controls.Add(b);
            progress = new ProgressBar { Width = 190, Height = 26, Margin = new Padding(12, 3, 0, 0) }; buttons.Controls.Add(progress);
            root.Controls.Add(buttons, 0, 6);
            root.Controls.Add(new Label { Text = "绿色：网络入口正常 / 明确需认证    橙色：访问验证或受限    红色：连接失败\r\n结果仅覆盖网络入口。账号、额度、发送消息与完整流式会话，请在登录后确认。", Dock = DockStyle.Fill, Padding = new Padding(0, 8, 0, 0), ForeColor = Color.FromArgb(110, 125, 146), Font = new Font("Microsoft YaHei UI", 8.5F) }, 0, 7);
            Controls.Add(root);
        }
        private Button Button(string text, int width, bool primary)
        { return new Button { Text = text, Width = width, Height = 33, FlatStyle = FlatStyle.Flat, BackColor = primary ? Color.FromArgb(38, 98, 197) : Color.White, ForeColor = primary ? Color.White : Color.FromArgb(49, 69, 96), Margin = new Padding(0, 0, 9, 0), Cursor = Cursors.Hand }; }
        private async Task StartCheck()
        {
            if (cancellation != null) return;
            string info; List<Route> available = Configuration.Routes(out info), selected;
            switch (mode.SelectedIndex)
            {
                case 1: selected = available.Where(x => x.System).ToList(); break;
                case 2: selected = new List<Route> { new Route { Id = "direct", Name = "直接连接", Proxy = "", NoProxy = "" } }; break;
                case 3: selected = available.Where(x => x.Id.StartsWith("env")).ToList(); break;
                case 4: selected = available.Where(x => x.Id.Contains("codex")).ToList(); break;
                case 5:
                    try { selected = new List<Route> { new Route { Id = "manual", Name = "手动代理", Proxy = Helpers.NormalizeProxy(manual.Text), NoProxy = "" } }; if (selected[0].Proxy.Length == 0) throw new ArgumentException(); }
                    catch { MessageBox.Show("请输入正确的代理，例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7890。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
                    break;
                default: selected = available; break;
            }
            if (selected.Count == 0) { MessageBox.Show("未发现所选代理配置。可以选择自动 / 系统网络，或手动填写代理。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            cancellation = new CancellationTokenSource(); CancellationToken token = cancellation.Token;
            table.Rows.Clear(); last = null; start.Enabled = false; cancel.Enabled = true; copy.Enabled = save.Enabled = false; mode.Enabled = manual.Enabled = timeout.Enabled = streaming.Enabled = false;
            proxyInfo.Text = info + "\r\n本次测试 " + selected.Count + " 条路径。";
            Summary pending = new Summary("检测中…", "正在建立连接并检查服务响应。", Verdict.Unknown); chatCard.Set(pending); codexCard.Set(pending); apiCard.Set(pending);
            int done = 0, total = selected.Count * Engine.Targets(streaming.Checked).Count + 3 + selected.Count(x => !x.System && !String.IsNullOrEmpty(x.Proxy));
            progress.Value = 0; progress.Maximum = total; status.Text = "正在检测，最长约 " + ((int)Math.Ceiling(selected.Count * Engine.Targets(streaming.Checked).Count / 4.0) * (int)timeout.Value + 8) + " 秒…";
            try
            {
                Action<CheckResult> notify = delegate(CheckResult r)
                {
                    if (IsDisposed || Disposing) return;
                    try { BeginInvoke((Action)delegate
                    {
                        if (IsDisposed) return;
                        AddRow(r);
                        done++; progress.Value = Math.Min(done, total); status.Text = "已完成 " + done + " / " + total + " 项；" + r.TargetName + "：" + r.State;
                    }); } catch (InvalidOperationException) { }
                };
                last = await Engine.Run(selected, info, (int)timeout.Value, streaming.Checked, notify, token);
                if (IsDisposed || Disposing) return;
                table.Rows.Clear();
                string[] order = { "chatgpt", "auth", "codex-web", "codex-backend", "api", "codex-ws", "api-ws", "proxy-port" };
                foreach (CheckResult r in last.Results.OrderBy(x => x.RouteId == "local" ? 2 : x.RouteId == "system" || x.RouteId == "direct" ? 0 : 1).ThenBy(x => Array.IndexOf(order, x.TargetId) < 0 ? 99 : Array.IndexOf(order, x.TargetId))) AddRow(r);
                chatCard.Set(last.ChatGpt); codexCard.Set(last.CodexChatGpt); apiCard.Set(last.CodexApi);
                status.Text = (last.Cancelled ? "检测已取消" : "检测完成") + " · " + last.Finished.ToString("HH:mm:ss") + " · " + String.Join("；", Engine.Advice(last).Take(1).ToArray());
                copy.Enabled = save.Enabled = true;
            }
            catch (Exception e)
            { if (!IsDisposed) { status.Text = "检测未完成（" + e.GetType().Name + "）。可重新检测。"; chatCard.Set(new Summary("检测未完成", "请重新检测或检查当前网络。", Verdict.Unknown)); } }
            finally
            {
                cancellation.Dispose(); cancellation = null;
                if (!IsDisposed) { start.Enabled = mode.Enabled = timeout.Enabled = streaming.Enabled = true; manual.Enabled = mode.SelectedIndex == 5; cancel.Enabled = false; }
            }
        }
        private void AddRow(CheckResult r)
        {
            int row = table.Rows.Add(r.RouteName, r.TargetName, r.State, r.Milliseconds + " ms", r.HttpCode == 0 ? "—" : r.HttpCode.ToString(), r.Detail);
            table.Rows[row].Cells[2].Style.ForeColor = ColorFor(r.Verdict);
            table.Rows[row].Cells[2].Style.Font = new Font(Font, FontStyle.Bold);
            table.Rows[row].Tag = r; table.Rows[row].Cells[5].ToolTipText = r.Detail + "\r\n" + r.Url + "\r\n" + r.Proxy;
        }
        private void SaveReport()
        {
            using (SaveFileDialog dialog = new SaveFileDialog { Title = "保存网络检测报告", Filter = "文本报告 (*.txt)|*.txt", InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), FileName = "ChatGPT_Codex_网络检测_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".txt" })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                try { File.WriteAllText(dialog.FileName, last.Text(), new UTF8Encoding(true)); status.Text = "报告已保存：" + dialog.FileName; }
                catch { MessageBox.Show("报告保存失败，请选择可写入的文件夹。", Text); }
            }
        }
        private void OpenUrl(string url)
        { try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { MessageBox.Show("无法打开默认浏览器，请手动访问：" + url, Text); } }
        internal static Color ColorFor(Verdict verdict)
        { return verdict == Verdict.Ready || verdict == Verdict.AuthRequired ? Color.FromArgb(12, 127, 95) : verdict == Verdict.Limited ? Color.FromArgb(177, 104, 22) : verdict == Verdict.Failed ? Color.FromArgb(191, 53, 64) : Color.FromArgb(91, 108, 133); }
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; ServicePointManager.DefaultConnectionLimit = 12;
            if (args.Length > 0 && args[0] == "--self-test")
            { try { SelfTest(args.Length > 1 ? args[1] : "self-test.txt"); return 0; } catch (Exception e) { File.WriteAllText(args.Length > 1 ? args[1] : "self-test.txt", "FAIL: " + e.Message); return 1; } }
            if (args.Length > 0 && args[0] == "--diagnose")
            {
                try
                {
                    string info; List<Route> routes = Configuration.Routes(out info);
                    RunReport report = Engine.Run(routes, info, 12, true, null, CancellationToken.None).GetAwaiter().GetResult();
                    string output = args.Length > 1 ? args[1] : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "ChatGPT_Codex_网络检测报告.txt");
                    File.WriteAllText(output, report.Text(), new UTF8Encoding(true));
                    if (args.Length > 2) File.WriteAllText(args[2], new JavaScriptSerializer().Serialize(new { report.Started, report.Finished, report.Cancelled, Results = report.Results, ChatGpt = report.ChatGpt, CodexChatGpt = report.CodexChatGpt, CodexApi = report.CodexApi }), new UTF8Encoding(false));
                    return 0;
                }
                catch (Exception e) { if (args.Length > 1) File.WriteAllText(args[1], "检测未完成：" + e.GetType().Name, new UTF8Encoding(true)); return 1; }
            }
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            string preview = args.Length > 1 && (args[0] == "--preview" || args[0] == "--smoke-ui") ? args[1] : null;
            Application.Run(new MainForm(preview, args.Length > 0 && args[0] == "--smoke-ui")); return 0;
        }
        private static void SelfTest(string output)
        {
            List<string> passed = new List<string>();
            Action<bool, string> check = delegate(bool ok, string title) { if (!ok) throw new Exception(title); passed.Add("PASS " + title); };
            Target api = new Target("api", "API", "https://api.openai.com/v1/models", false);
            Target page = new Target("chatgpt", "ChatGPT", "https://chatgpt.com/", false);
            CheckResult r = new CheckResult { HttpCode = 401 }; Transport.Classify(r, api, "{\"error\":{\"message\":\"Missing bearer authentication in header\"}}", "");
            check(r.Verdict == Verdict.AuthRequired, "401 missing bearer proves auth entry only");
            r = new CheckResult { HttpCode = 401 }; Transport.Classify(r, api, "{\"error\":{\"code\":\"ip_not_authorized\",\"message\":\"authentication\"}}", "");
            check(r.Verdict == Verdict.Limited, "401 IP policy never green");
            r = new CheckResult { HttpCode = 403 }; Transport.Classify(r, page, "<title>Just a moment...</title><div>cf-chl-test</div>", "");
            check(r.Verdict == Verdict.Limited, "Cloudflare challenge never green");
            r = new CheckResult { HttpCode = 403 }; Transport.Classify(r, api, "{\"error\":\"unsupported_country_region_territory\"}", "");
            check(r.Verdict == Verdict.Limited && r.State == "服务地区限制", "region block remains restricted");
            r = new CheckResult { HttpCode = 429 }; Transport.Classify(r, api, "{}", ""); check(r.Verdict == Verdict.Limited, "429 never green");
            r = new CheckResult { HttpCode = 200 }; Transport.Classify(r, page, "<html>Sign in to WiFi</html>", ""); check(r.Verdict == Verdict.Unknown, "captive portal 200 not accepted");
            r = new CheckResult { HttpCode = 200 }; Transport.Classify(r, page, "<html>ChatGPT</html>", ""); check(r.Verdict == Verdict.Ready, "expected page is reachable");
            r = new CheckResult { HttpCode = 200 }; Transport.Classify(r, page, "<title>Just a moment</title>ChatGPT", "cf-mitigated: challenge"); check(r.Verdict == Verdict.Limited, "200 challenge not accepted");
            r = new CheckResult { HttpCode = 401 }; Transport.Classify(r, api, "<html>Sign in</html>", ""); check(r.Verdict == Verdict.Unknown, "HTML 401 is not trusted as API auth");
            r = new CheckResult { HttpCode = 404 }; Transport.Classify(r, api, "{}", ""); check(r.Verdict == Verdict.Unknown, "404 cannot prove API usability");
            r = new CheckResult { HttpCode = 503 }; Transport.Classify(r, api, "{}", ""); check(r.Verdict == Verdict.Limited, "service outage cannot be green");
            Target ws = new Target("api-ws", "API streaming", "https://api.openai.com/v1/responses", true);
            r = new CheckResult { HttpCode = 401 }; Transport.Classify(r, ws, "{\"error\":\"Missing bearer authentication\"}", ""); check(r.Verdict == Verdict.AuthRequired && r.Detail.Contains("尚未完成"), "WebSocket auth is not an upgrade success");
            check(Helpers.NormalizeProxy("127.0.0.1:7890") == "http://127.0.0.1:7890", "proxy normalization");
            check(!Helpers.SafeProxy("http://user:secret@localhost:7890").Contains("secret"), "proxy credentials redacted");
            check(Helpers.Bypasses("api.openai.com", ".openai.com,localhost") && !Helpers.Bypasses("evilopenai.com", ".openai.com"), "NO_PROXY domain boundaries");
            RunReport report = new RunReport(); report.Routes.Add(new Route { Id = "system", Name = "system" }); report.Routes.Add(new Route { Id = "env", Name = "env" });
            report.Results.Add(new CheckResult { RouteId = "system", TargetId = "api", Verdict = Verdict.Failed }); report.Results.Add(new CheckResult { RouteId = "env", TargetId = "api", Verdict = Verdict.AuthRequired });
            Summary summary = Engine.Summarize(report, new[] { "api" }, "API"); check(summary.Title == "部分路径可达", "proxy success does not hide system failure");
            report.Results.Clear(); report.Results.Add(new CheckResult { RouteId = "system", TargetId = "api", Verdict = Verdict.AuthRequired });
            summary = Engine.Summarize(report, new[] { "api" }, "API"); check(summary.Verdict != Verdict.Ready, "missing required route never all green");
            using (CancellationTokenSource cancelled = new CancellationTokenSource())
            {
                cancelled.Cancel();
                RunReport cancelledReport = Engine.Run(new List<Route> { new Route { Id = "direct", Name = "test", Proxy = "" } }, "test", 5, false, null, cancelled.Token).GetAwaiter().GetResult();
                check(cancelledReport.Cancelled && cancelledReport.Results.Count == 0, "cancelled run reports incomplete results honestly");
            }
            CheckResult closed = Transport.Probe(new Route { Id = "local-test", Name = "test", Proxy = "", NoProxy = "" }, new Target("loopback", "closed port", "https://127.0.0.1:1/", false), 5, CancellationToken.None);
            check(closed.Verdict == Verdict.Failed && closed.HttpCode == 0, "closed socket reports a real connection failure");
            File.WriteAllText(output, String.Join("\r\n", passed.ToArray()), new UTF8Encoding(false));
        }
    }
}
