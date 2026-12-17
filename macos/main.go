package main

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var page string

type Route struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Display    string `json:"display"`
	Proxy      string `json:"-"`
	NoProxy    string `json:"-"`
	Unresolved bool   `json:"unresolved"`
}
type Target struct {
	ID, Name, URL string
	WebSocket     bool
}
type Result struct {
	RouteID    string `json:"routeId"`
	RouteName  string `json:"routeName"`
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	URL        string `json:"url"`
	Proxy      string `json:"proxy"`
	State      string `json:"state"`
	Detail     string `json:"detail"`
	HTTP       int    `json:"http"`
	Millis     int64  `json:"millis"`
	Verdict    string `json:"verdict"`
}
type Summary struct {
	Title   string `json:"title"`
	Detail  string `json:"detail"`
	Verdict string `json:"verdict"`
}
type Report struct {
	Started   string   `json:"started"`
	Finished  string   `json:"finished"`
	Timeout   int      `json:"timeout"`
	Running   bool     `json:"running"`
	Cancelled bool     `json:"cancelled"`
	Done      int      `json:"done"`
	Total     int      `json:"total"`
	Info      string   `json:"info"`
	Routes    []Route  `json:"routes"`
	Results   []Result `json:"results"`
	ChatGPT   Summary  `json:"chatgpt"`
	Codex     Summary  `json:"codex"`
	API       Summary  `json:"api"`
	Advice    []string `json:"advice"`
}
type Options struct {
	Mode      string `json:"mode"`
	Proxy     string `json:"proxy"`
	Timeout   int    `json:"timeout"`
	Streaming bool   `json:"streaming"`
}
type App struct {
	mu            sync.Mutex
	report        Report
	cancel        context.CancelFunc
	token, origin string
}

func targets(streaming bool) []Target {
	t := []Target{
		{"chatgpt", "ChatGPT 网页", "https://chatgpt.com/", false},
		{"auth", "OpenAI 登录入口", "https://auth.openai.com/.well-known/openid-configuration", false},
		{"codex-web", "Codex 网页", "https://chatgpt.com/codex", false},
		{"codex-backend", "Codex 标准后端入口", "https://chatgpt.com/backend-api/codex/models?client_version=0.0.0", false},
		{"api", "OpenAI API 认证入口", "https://api.openai.com/v1/models", false},
	}
	if streaming {
		t = append(t, Target{"codex-ws", "Codex 流式入口（附加）", "https://chatgpt.com/backend-api/codex/responses", true}, Target{"api-ws", "API 流式入口（附加）", "https://api.openai.com/v1/responses", true})
	}
	return t
}
func proxyValue(raw string) (string, error) {
	v := strings.Trim(strings.TrimSpace(raw), "\"'")
	if v == "" {
		return "", nil
	}
	if !strings.Contains(v, "://") {
		v = "http://" + v
	}
	u, err := url.Parse(v)
	if err != nil || u.Hostname() == "" || strings.ContainsAny(v, "\r\n\x00") {
		return "", errors.New("代理地址格式不正确")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks4", "socks4a", "socks5", "socks5h":
	default:
		return "", errors.New("请输入 HTTP 或 SOCKS 代理地址")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("代理地址不能包含路径或查询参数")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("代理端口不正确")
		}
	}
	return v, nil
}
func safeProxy(raw string) string {
	v, err := proxyValue(raw)
	if err != nil {
		return "已配置，格式待检查"
	}
	if v == "" {
		return "无显式代理（仍可能经过 VPN / TUN）"
	}
	u, _ := url.Parse(v)
	hidden := u.User != nil
	u.User = nil
	if hidden {
		return u.String() + "（认证信息已隐藏）"
	}
	return u.String()
}
func pickProxy(values map[string]string) string {
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		if values[k] != "" {
			return values[k]
		}
	}
	return ""
}
func parseEnv(text string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToUpper(strings.TrimSpace(key))
		if key != "HTTPS_PROXY" && key != "HTTP_PROXY" && key != "ALL_PROXY" && key != "NO_PROXY" {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') {
			end := strings.IndexByte(value[1:], value[0])
			if end >= 0 {
				value = value[1 : 1+end]
			}
		} else if i := strings.Index(value, " #"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		values[key] = value
	}
	return values
}
func parseSystemProxy(text string) (Route, string) {
	scalar := func(key string) string {
		m := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `\s*:\s*([^\r\n]+)`).FindStringSubmatch(text)
		if len(m) == 2 {
			return strings.TrimSpace(m[1])
		}
		return ""
	}
	r := Route{ID: "system", Name: "Mac 系统网络", Display: "系统未配置显式代理"}
	if scalar("ProxyAutoConfigEnable") == "1" || scalar("ProxyAutoDiscoveryEnable") == "1" {
		r.Unresolved = true
		r.Display = "系统启用了 PAC / 自动代理规则"
		return r, "系统启用了自动代理；本版不能执行 PAC，请手动填入实际代理后检测。"
	}
	for _, key := range []string{"HTTPS", "SOCKS"} {
		if scalar(key+"Enable") != "1" {
			continue
		}
		host, port := scalar(key+"Proxy"), scalar(key+"Port")
		if host == "" || port == "" {
			continue
		}
		scheme := "http"
		if key == "SOCKS" {
			scheme = "socks5h"
		}
		r.Proxy = scheme + "://" + net.JoinHostPort(host, port)
		r.Display = safeProxy(r.Proxy)
		break
	}
	if m := regexp.MustCompile(`(?s)ExceptionsList\s*:\s*<array>\s*\{(.*?)\}`).FindStringSubmatch(text); len(m) == 2 {
		var exceptions []string
		for _, line := range strings.Split(m[1], "\n") {
			_, value, ok := strings.Cut(line, " : ")
			if ok {
				value = strings.TrimSpace(value)
				if strings.HasPrefix(value, "*.") {
					value = value[1:]
				}
				if value != "<local>" {
					exceptions = append(exceptions, value)
				}
			}
		}
		r.NoProxy = strings.Join(exceptions, ",")
	}
	if r.Proxy == "" {
		return r, "Mac 系统未配置显式代理（仍可能经过 VPN / TUN）"
	}
	return r, "Mac 系统代理：" + r.Display
}
func detectRoutes() ([]Route, string) {
	var routes []Route
	var facts []string
	if runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		output, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
		cancel()
		if err != nil {
			routes = append(routes, Route{ID: "system", Name: "Mac 系统网络", Unresolved: true, Display: "系统代理读取失败"})
			facts = append(facts, "系统代理读取失败，请选直接 / 手动路径")
		} else {
			r, info := parseSystemProxy(string(output))
			routes = append(routes, r)
			facts = append(facts, info)
		}
	} else {
		routes = append(routes, Route{ID: "system", Name: "跨平台逻辑验证路径", Display: "无显式代理"})
		facts = append(facts, "当前为 Windows 验证运行；不是 Mac 的网络结果")
	}
	values := map[string]string{}
	for _, key := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"} {
		values[key] = os.Getenv(key)
		if values[key] == "" {
			values[key] = os.Getenv(strings.ToLower(key))
		}
	}
	if p := pickProxy(values); p != "" {
		routes = append(routes, Route{ID: "env", Name: "环境变量代理", Proxy: p, NoProxy: values["NO_PROXY"], Display: safeProxy(p)})
		facts = append(facts, "环境变量代理："+safeProxy(p))
	} else {
		facts = append(facts, "启动环境未提供代理变量")
	}
	home, _ := os.UserHomeDir()
	codexHome := os.Getenv("CODEX_HOME")
	if codexHome == "" {
		codexHome = filepath.Join(home, ".codex")
	}
	file := filepath.Join(codexHome, ".env")
	if stat, err := os.Stat(file); err == nil && stat.Size() < 1024*1024 {
		if contents, err := os.ReadFile(file); err == nil {
			v := parseEnv(string(contents))
			if p := pickProxy(v); p != "" {
				duplicate := -1
				for i, r := range routes {
					if r.ID == "env" && r.Proxy == p && r.NoProxy == v["NO_PROXY"] {
						duplicate = i
					}
				}
				if duplicate >= 0 {
					routes[duplicate].ID = "env-codex"
					routes[duplicate].Name = "环境变量 / Codex .env"
				} else {
					routes = append(routes, Route{ID: "codex", Name: "Codex .env 代理", Proxy: p, NoProxy: v["NO_PROXY"], Display: safeProxy(p)})
				}
				facts = append(facts, "Codex .env 代理："+safeProxy(p))
			}
		}
	}
	return routes, strings.Join(facts, "；")
}
func selectedRoutes(o Options) ([]Route, string, error) {
	routes, info := detectRoutes()
	var chosen []Route
	switch o.Mode {
	case "", "auto":
		return routes, info, nil
	case "system":
		chosen = routes[:1]
	case "direct":
		chosen = []Route{{ID: "direct", Name: "直接连接", Display: "无显式代理（仍可能经过 VPN / TUN）"}}
	case "env", "codex":
		for _, r := range routes {
			if r.ID == o.Mode || r.ID == "env-codex" {
				chosen = append(chosen, r)
			}
		}
	case "manual":
		p, err := proxyValue(o.Proxy)
		if err != nil {
			return nil, info, err
		}
		if p == "" {
			return nil, info, errors.New("请填写正确的代理，例如 http://127.0.0.1:7890")
		}
		chosen = []Route{{ID: "manual", Name: "手动代理", Proxy: p, Display: safeProxy(p)}}
	default:
		return nil, info, errors.New("检测路径不正确")
	}
	if len(chosen) == 0 {
		return nil, info, errors.New("没有发现所选代理；请选择自动 / 直接连接，或填写手动代理")
	}
	return chosen, info, nil
}
func curlPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("WINDIR"), "System32", "curl.exe")
	}
	return "/usr/bin/curl"
}
func curlQuote(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "")
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
func readPrefix(path string, max int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, max))
	return string(b)
}
func allowedHost(host string) bool {
	return host == "chatgpt.com" || strings.HasSuffix(host, ".chatgpt.com") || host == "openai.com" || strings.HasSuffix(host, ".openai.com")
}
func failure(r *Result, code int) {
	r.Verdict = "failed"
	r.State = "网络请求失败"
	r.Detail = fmt.Sprintf("HTTPS 检测未完成，错误编号 %d。", code)
	switch code {
	case 5, 6:
		r.State = "域名解析失败"
		r.Detail = "检测路径不能解析代理或目标域名；检查 DNS 和代理解析方式。"
	case 7:
		r.State = "连接失败"
		r.Detail = "无法建立连接；检查代理是否监听、网络路由及防火墙。"
	case 28:
		r.State = "连接超时"
		r.Detail = "DNS、连接、TLS 或响应超时；可更换网络 / 代理，或增加单项超时重测。"
	case 35, 60, 77, 83:
		r.State = "TLS / 证书失败"
		r.Detail = "HTTPS 安全连接失败；检查系统时间、证书及网络拦截。未关闭证书校验。"
	case 56:
		r.State = "连接被中断"
		r.Detail = "代理或远端中断连接；检查当前线路和代理规则。"
	case 97:
		r.State = "代理握手失败"
		r.Detail = "代理未完成握手；核对类型、地址、端口和认证。"
	case 63:
		r.State = "响应超出检测上限"
		r.Verdict = "unknown"
		r.Detail = "收到响应，但内容过大；请用浏览器确认。"
	}
}
func classify(r *Result, t Target, body, headers string) {
	b, h := strings.ToLower(body), strings.ToLower(headers)
	jsonBody := strings.HasPrefix(strings.TrimSpace(b), "{") || strings.HasPrefix(strings.TrimSpace(b), "[")
	region := strings.Contains(b, "unsupported_country") || strings.Contains(b, "unsupported_region") || strings.Contains(b, "country, region, or territory not supported") || strings.Contains(b, "geo_blocked")
	if region || strings.Contains(b, "ip_not_authorized") || strings.Contains(b, "account_deactivated") || strings.Contains(b, "organization_deactivated") {
		r.Verdict = "limited"
		r.State = "访问策略限制"
		if region {
			r.State = "服务地区限制"
		}
		r.Detail = "服务已回应，但存在地区 / IP / 账号访问限制；不能判为可用。"
		return
	}
	if strings.Contains(b, "cf-chl-") || strings.Contains(b, "just a moment") || strings.Contains(b, "verify you are human") || strings.Contains(h, "cf-mitigated: challenge") {
		r.Verdict = "limited"
		r.State = "需要浏览器验证"
		r.Detail = "到达访问验证页面；请在浏览器完成验证。未登录自动请求不能确认真实会话可用。"
		return
	}
	if r.HTTP == 101 && t.WebSocket {
		r.Verdict = "ready"
		r.State = "流式入口已升级"
		r.Detail = "收到 WebSocket 升级响应；未验证持续会话。"
		return
	}
	if r.HTTP == 401 && t.ID != "chatgpt" && t.ID != "codex-web" && jsonBody && (strings.Contains(b, "bearer") || strings.Contains(b, "unauthorized") || strings.Contains(b, "authentication") || strings.Contains(b, "authorization") || strings.Contains(b, "not authenticated")) {
		r.Verdict = "auth"
		r.State = "入口可达，需登录"
		r.Detail = "收到明确的认证要求；网络入口可达，账号和模型使用权限待验证。"
		if t.WebSocket {
			r.Detail = "流式请求已到达认证入口；未完成 WebSocket 升级，持续连接能力待验证。"
		}
		return
	}
	if r.HTTP >= 200 && r.HTTP < 300 {
		expected := false
		switch t.ID {
		case "auth":
			expected = jsonBody && strings.Contains(b, "issuer") && strings.Contains(b, "openai.com")
		case "api":
			expected = jsonBody && strings.Contains(b, "data") && strings.Contains(b, "object")
		case "codex-backend":
			expected = jsonBody && (strings.Contains(b, "models") || strings.Contains(b, "data"))
		default:
			expected = !t.WebSocket && (strings.Contains(b, "chatgpt") || strings.Contains(b, "codex"))
		}
		if expected {
			r.Verdict = "ready"
			r.State = "HTTPS 入口正常"
			r.Detail = "安全连接成功，收到预期服务内容；真实消息 / 任务仍需登录确认。"
		} else {
			r.Verdict = "unknown"
			r.State = "已响应，内容待确认"
			r.Detail = "响应内容不足以确认服务，可能是网络门户或接口变更。"
		}
		return
	}
	r.Verdict = "limited"
	switch r.HTTP {
	case 403:
		r.State = "访问被拒绝"
		r.Detail = "HTTP 403；可能与访问验证、线路 IP 或地区策略有关，不能确认可用。"
	case 407:
		r.State = "代理需要认证"
		r.Detail = "代理要求身份验证；目标服务连接尚未确认。"
	case 429:
		r.State = "请求受到限制"
		r.Detail = "HTTP 429；稍后重试。未登录检测不能区分账号额度。"
	default:
		if r.HTTP >= 500 {
			r.State = "服务 / 网关异常"
			r.Detail = fmt.Sprintf("HTTP %d；服务或中间网关异常，请稍后重试。", r.HTTP)
		} else {
			r.Verdict = "unknown"
			r.State = "已响应，结果待确认"
			r.Detail = fmt.Sprintf("HTTP %d；可能是接口变更、请求方式或认证限制，不能判为可用。", r.HTTP)
		}
	}
}
func probe(parent context.Context, route Route, t Target, timeout int) Result {
	r := Result{RouteID: route.ID, RouteName: route.Name, TargetID: t.ID, TargetName: t.Name, URL: t.URL, Proxy: route.Display, Verdict: "unknown"}
	started := time.Now()
	if route.Unresolved {
		r.State = "系统自动代理待确认"
		r.Detail = "系统启用了 PAC / 自动发现，或代理读取失败。本版未执行该规则；请选择手动实际代理或直接路径。"
		return r
	}
	p, err := proxyValue(route.Proxy)
	if err != nil {
		r.Verdict = "failed"
		r.State = "代理格式不正确"
		r.Detail = "请核对代理类型、地址和端口。"
		return r
	}
	dir, err := os.MkdirTemp("", "ChatGPTCodexCheck-")
	if err != nil {
		r.State = "检测无法开始"
		r.Detail = "无法创建本机临时文件。"
		return r
	}
	defer os.RemoveAll(dir)
	bodyFile, headersFile, configFile := filepath.Join(dir, "body.txt"), filepath.Join(dir, "headers.txt"), filepath.Join(dir, "curl.cfg")
	noProxy := route.NoProxy
	if p == "" {
		noProxy = "*"
	}
	var cfg strings.Builder
	cfg.WriteString("silent\nshow-error\ncompressed\ngloboff\nlocation\nproto = \"=https\"\nproto-redir = \"=https\"\nmax-redirs = 5\nmax-filesize = 4194304\n")
	fmt.Fprintf(&cfg, "connect-timeout = %d\nmax-time = %d\noutput = %s\ndump-header = %s\nurl = %s\nproxy = %s\nnoproxy = %s\nuser-agent = \"ChatGPTCodexNetworkCheckMac/1.0\"\n", min(timeout, 7), timeout, curlQuote(bodyFile), curlQuote(headersFile), curlQuote(t.URL), curlQuote(p), curlQuote(noProxy))
	cfg.WriteString("write-out = \"__CHECK__%{http_code}|%{time_total}|%{url_effective}|%{ssl_verify_result}|%{http_connect}\"\n")
	if t.WebSocket {
		cfg.WriteString("http1.1\nheader = \"Connection: Upgrade\"\nheader = \"Upgrade: websocket\"\nheader = \"Sec-WebSocket-Version: 13\"\nheader = \"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\"\n")
	}
	if err = os.WriteFile(configFile, []byte(cfg.String()), 0600); err != nil {
		r.State = "检测无法开始"
		r.Detail = "无法写入本机临时文件。"
		return r
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(timeout+4)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, curlPath(), "--disable", "--config", configFile)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	r.Millis = time.Since(started).Milliseconds()
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(stdout.String(), "__CHECK__")), "|")
	if len(parts) >= 5 {
		r.HTTP, _ = strconv.Atoi(parts[0])
		if sec, e := strconv.ParseFloat(parts[1], 64); e == nil {
			r.Millis = int64(sec * 1000)
		}
		final, e := url.Parse(parts[2])
		original, _ := url.Parse(t.URL)
		if e == nil && r.HTTP > 0 && final.Hostname() != original.Hostname() && !allowedHost(final.Hostname()) {
			r.Verdict = "limited"
			r.State = "跳转到其他网站"
			r.Detail = "响应跳转到非 OpenAI 网站，可能需要网络门户登录。"
			return r
		}
		proxyCode, _ := strconv.Atoi(parts[4])
		if proxyCode >= 400 {
			r.Verdict = "limited"
			r.State = "代理拒绝连接"
			if proxyCode == 407 {
				r.State = "代理需要认证"
			}
			r.Detail = fmt.Sprintf("代理 CONNECT 返回 HTTP %d，尚未连接到目标服务。", proxyCode)
			return r
		}
	}
	if parent.Err() != nil {
		r.State = "已取消"
		r.Detail = "请求已取消，结果未完成。"
		return r
	}
	if err != nil && r.HTTP != 101 {
		code := 28
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		}
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			r.State = "系统 curl 不可用"
			r.Detail = "未找到 macOS 系统网络工具。"
			return r
		}
		failure(&r, code)
		return r
	}
	classify(&r, t, readPrefix(bodyFile, 200000), readPrefix(headersFile, 100000))
	return r
}
func shortRoute(r Route) string {
	switch r.ID {
	case "system":
		return "系统路径"
	case "env-codex":
		return "环境变量 / Codex"
	case "env":
		return "环境变量"
	case "codex":
		return "Codex 配置"
	default:
		return r.Name
	}
}
func summarize(report Report, core []string) Summary {
	allGood, anyGood, anyLimited, anyFailed := len(report.Routes) > 0, false, false, false
	var lines []string
	for _, route := range report.Routes {
		good, limited, failed := true, false, false
		for _, id := range core {
			found := false
			for _, r := range report.Results {
				if r.RouteID == route.ID && r.TargetID == id {
					found = r.Verdict == "ready" || r.Verdict == "auth"
					limited = limited || r.Verdict == "limited"
					failed = failed || r.Verdict == "failed"
				}
			}
			good = good && found
		}
		allGood = allGood && good
		anyGood = anyGood || good
		anyLimited = anyLimited || limited
		anyFailed = anyFailed || failed
		state := "尚无法确认"
		if good {
			state = "入口可达 · 使用待验证"
		} else if failed {
			state = "连接失败 / 超时"
		} else if limited {
			state = "访问受限 / 需验证"
		}
		lines = append(lines, shortRoute(route)+"："+state)
	}
	s := Summary{Title: "尚无法确认", Detail: strings.Join(lines, "\n"), Verdict: "unknown"}
	if allGood {
		s.Title = "网络入口可达"
		s.Verdict = "ready"
	} else if anyGood {
		s.Title = "部分路径可达"
		s.Verdict = "limited"
	} else if anyLimited {
		s.Title = "有响应，需验证"
		s.Verdict = "limited"
	} else if anyFailed {
		s.Title = "测试路径连接失败"
		s.Verdict = "failed"
	}
	if report.Cancelled {
		s.Title = "检测已取消"
	}
	return s
}
func complete(r *Report) {
	r.Running = false
	r.Finished = time.Now().Format("2006-01-02 15:04:05 -07:00")
	r.ChatGPT = summarize(*r, []string{"chatgpt", "auth"})
	r.Codex = summarize(*r, []string{"codex-backend", "auth"})
	r.API = summarize(*r, []string{"api"})
	r.Advice = []string{"“入口可达，需登录”表示认证入口已回应。账号、额度、真实消息 / 任务及持续流式连接仍需登录后验证。"}
	for _, route := range r.Routes {
		if route.Unresolved {
			r.Advice = append(r.Advice, "系统启用了 PAC / 自动代理或读取失败；本版不能复现该规则，请手动填入实际代理检测。")
			break
		}
	}
	for _, row := range r.Results {
		if row.HTTP == 403 || row.State == "需要浏览器验证" {
			r.Advice = append(r.Advice, "点击“打开 ChatGPT / Codex”在浏览器确认访问验证。浏览器会话可能与未登录检测不同。")
			break
		}
	}
	for _, row := range r.Results {
		if row.Verdict == "failed" {
			r.Advice = append(r.Advice, "检查失败路径的代理端口与线路；切换网络 / 代理后重新检测。")
			break
		}
	}
}
func run(ctx context.Context, routes []Route, info string, o Options, update func(Report)) Report {
	t := targets(o.Streaming)
	report := Report{Started: time.Now().Format("2006-01-02 15:04:05 -07:00"), Timeout: o.Timeout, Running: true, Total: len(routes) * len(t), Info: info, Routes: routes, Results: []Result{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	gate := make(chan struct{}, 4)
	for _, route := range routes {
		for _, target := range t {
			wg.Add(1)
			go func(route Route, target Target) {
				defer wg.Done()
				select {
				case gate <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-gate }()
				if ctx.Err() != nil {
					return
				}
				row := probe(ctx, route, target, o.Timeout)
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				report.Results = append(report.Results, row)
				report.Done = len(report.Results)
				if update != nil {
					snapshot := report
					snapshot.Results = append([]Result(nil), report.Results...)
					update(snapshot)
				}
				mu.Unlock()
			}(route, target)
		}
	}
	wg.Wait()
	report.Cancelled = ctx.Err() != nil
	complete(&report)
	return report
}
func reportText(r Report) string {
	var s strings.Builder
	fmt.Fprintf(&s, "ChatGPT 与 Codex 网络检测 · macOS 版 v1.0\n检测时间：%s\n单项超时：%d 秒\n检测完成：%s\n\n", r.Started, r.Timeout, r.Finished)
	if r.Cancelled {
		s.WriteString("状态：已取消，仅包含已完成项目\n\n")
	}
	fmt.Fprintf(&s, "ChatGPT：%s\n%s\nCodex · ChatGPT 登录路径：%s\n%s\nCodex · OpenAI API 路径：%s\n%s\n\n代理概况：%s\n", r.ChatGPT.Title, r.ChatGPT.Detail, r.Codex.Title, r.Codex.Detail, r.API.Title, r.API.Detail, r.Info)
	for _, route := range r.Routes {
		fmt.Fprintf(&s, "测试路径：%s；%s\n", route.Name, route.Display)
	}
	s.WriteByte('\n')
	rows := append([]Result(nil), r.Results...)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].RouteID < rows[j].RouteID })
	for _, row := range rows {
		fmt.Fprintf(&s, "[%s] %s：%s；%d ms；HTTP %d\n  %s\n  地址：%s\n  路径：%s\n", row.RouteName, row.TargetName, row.State, row.Millis, row.HTTP, row.Detail, row.URL, row.Proxy)
	}
	s.WriteByte('\n')
	for _, advice := range r.Advice {
		s.WriteString("建议：" + advice + "\n")
	}
	s.WriteString("\n结果仅覆盖标准 OpenAI 网络入口，不验证登录账号、模型权限、额度、真实消息或完整流式会话。\n不会发起模型生成请求；不会提取或发送账号密码、API Key、Cookie 或 Codex 登录令牌。报告不会保存响应正文或代理密码。\nFinder 启动的应用不一定继承终端的代理环境变量；可使用 Codex .env 或手动代理。系统 PAC / 自动代理脚本不执行，不会把该路径误判为直连成功。\n")
	return s.String()
}
func (a *App) start(o Options) error {
	if o.Timeout < 5 || o.Timeout > 30 {
		o.Timeout = 12
	}
	routes, info, err := selectedRoutes(o)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.report.Running {
		return errors.New("检测正在进行，请等待或取消")
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.report = Report{Running: true, Timeout: o.Timeout, Started: time.Now().Format("2006-01-02 15:04:05 -07:00"), Total: len(routes) * len(targets(o.Streaming)), Info: info, Routes: routes, Results: []Result{}}
	go func() {
		r := run(ctx, routes, info, o, func(snapshot Report) { a.mu.Lock(); a.report = snapshot; a.mu.Unlock() })
		a.mu.Lock()
		a.report = r
		a.cancel = nil
		a.mu.Unlock()
		cancel()
	}()
	return nil
}
func (a *App) snapshot() Report {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.report
	r.Results = append([]Result(nil), a.report.Results...)
	return r
}
func writeJSON(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(data)
}
func (a *App) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Host != strings.TrimPrefix(a.origin, "http://") || r.URL.Query().Get("token") != a.token {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != a.origin {
			http.Error(w, "Origin denied", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+a.token+"'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; frame-ancestors 'none'")
			io.WriteString(w, strings.ReplaceAll(page, "__TOKEN__", a.token))
			return
		}
		if r.URL.Path == "/api/state" && r.Method == "GET" {
			writeJSON(w, a.snapshot())
			return
		}
		if r.Method != "POST" {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var payload Options
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&payload); err != nil {
			writeJSON(w, map[string]string{"error": "请求格式不正确"})
			return
		}
		switch r.URL.Path {
		case "/api/start":
			if err := a.start(payload); err != nil {
				writeJSON(w, map[string]string{"error": err.Error()})
			} else {
				writeJSON(w, map[string]bool{"ok": true})
			}
		case "/api/cancel":
			a.mu.Lock()
			if a.cancel != nil {
				a.cancel()
			}
			a.mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})
		case "/api/report":
			report := a.snapshot()
			if report.Running || report.Finished == "" {
				writeJSON(w, map[string]string{"error": "请等待检测结束"})
				return
			}
			writeJSON(w, map[string]string{"text": reportText(report)})
		case "/api/save":
			report := a.snapshot()
			if report.Running || report.Finished == "" {
				writeJSON(w, map[string]string{"error": "请等待检测结束"})
				return
			}
			home, _ := os.UserHomeDir()
			path := filepath.Join(home, "Desktop", "ChatGPT_Codex_网络检测_"+time.Now().Format("20060102_150405")+"_"+a.token[:4]+".txt")
			if err := os.WriteFile(path, []byte(reportText(report)), 0600); err != nil {
				writeJSON(w, map[string]string{"error": "报告未能保存，请用“复制报告”"})
			} else {
				writeJSON(w, map[string]string{"path": path})
			}
		case "/api/copy":
			report := a.snapshot()
			if report.Running || report.Finished == "" || runtime.GOOS != "darwin" {
				writeJSON(w, map[string]string{"error": "请使用界面的复制功能"})
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/usr/bin/pbcopy")
			cmd.Stdin = strings.NewReader(reportText(report))
			if err := cmd.Run(); err != nil {
				writeJSON(w, map[string]string{"error": "无法访问剪贴板，可保存报告"})
			} else {
				writeJSON(w, map[string]bool{"ok": true})
			}
		case "/api/open":
			address := "https://chatgpt.com/"
			if payload.Mode == "codex" {
				address = "https://chatgpt.com/codex"
			}
			if runtime.GOOS == "darwin" {
				cmd := exec.Command("/usr/bin/open", address)
				if err := cmd.Start(); err == nil {
					go cmd.Wait()
				}
			}
			writeJSON(w, map[string]bool{"ok": true})
		default:
			http.NotFound(w, r)
		}
	})
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "--diagnose" {
		path := "report.txt"
		if len(os.Args) > 2 {
			path = os.Args[2]
		}
		o := Options{Mode: "auto", Timeout: 12, Streaming: true}
		routes, info, err := selectedRoutes(o)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		report := run(context.Background(), routes, info, o, nil)
		if err := os.WriteFile(path, []byte(reportText(report)), 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if len(os.Args) > 3 {
			data, _ := json.MarshalIndent(report, "", "  ")
			os.WriteFile(os.Args[3], data, 0600)
		}
		return
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	secret := make([]byte, 24)
	if _, err = rand.Read(secret); err != nil {
		panic(err)
	}
	app := &App{token: hex.EncodeToString(secret), origin: "http://" + listener.Addr().String()}
	server := &http.Server{Handler: app.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 35 * time.Second}
	go server.Serve(listener)
	defer server.Close()
	address := app.origin + "/?token=" + app.token
	if len(os.Args) > 1 && os.Args[1] == "--headless" {
		fmt.Println(address)
		if len(os.Args) > 2 {
			os.WriteFile(os.Args[2], []byte(address), 0600)
		}
		select {}
	}
	if runtime.GOOS != "darwin" {
		fmt.Fprintln(os.Stderr, "GUI requires macOS; use --headless for validation")
		return
	}
	executable, _ := os.Executable()
	contents := filepath.Dir(filepath.Dir(executable))
	script := filepath.Join(contents, "Resources", "window.js")
	icon := filepath.Join(contents, "Resources", "NetworkCheck.icns")
	cmd := exec.Command("/usr/bin/osascript", "-l", "JavaScript", script, address, icon)
	var log bytes.Buffer
	cmd.Stderr = &log
	err = cmd.Run()
	app.mu.Lock()
	if app.cancel != nil {
		app.cancel()
	}
	app.mu.Unlock()
	if err != nil {
		home, _ := os.UserHomeDir()
		folder := filepath.Join(home, "Library", "Logs", "ChatGPTCodexNetworkCheck")
		os.MkdirAll(folder, 0700)
		os.WriteFile(filepath.Join(folder, "startup.log"), log.Bytes(), 0600)
		exec.Command("/usr/bin/osascript", "-e", `display alert "网络检测程序未能打开" message "启动记录保存在 Library/Logs/ChatGPTCodexNetworkCheck/startup.log。请把记录发回，以便修复 Mac 启动问题。" as critical`).Run()
	}
}
