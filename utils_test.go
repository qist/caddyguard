package caddyguard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		// 公网
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"172.32.0.1", true},
		{"2606:4700:4700::1111", true},
		// 私网
		{"10.8.28.200", false},
		{"172.16.0.1", false},
		{"172.31.255.254", false},
		{"192.168.1.10", false},
		{"fc00::1", false},
		{"fd12:3456::1", false},
		// 回环/未指定
		{"127.0.0.1", false},
		{"127.1.2.3", false},
		{"0.0.0.0", false},
		{"::1", false},
		{"::", false},
		// 链路本地/组播/保留/文档/CGNAT
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"224.0.0.1", false},
		{"ff02::1", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"192.0.0.1", false},
		{"192.0.2.1", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"198.18.0.1", false},
		{"2001:db8::1", false},
		// IPv4-mapped
		{"::ffff:10.8.28.200", false},
		{"::ffff:8.8.8.8", true},
		// 非法
		{"not-an-ip", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isPublicIP(tt.ip); got != tt.want {
			t.Errorf("isPublicIP(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestGetClientIPRejectsNonPublicProxyHeaders(t *testing.T) {
	const remote = "10.0.0.5" // 内网 remote_addr (isCDNIP 内部代理短路 → 信任代理头路径)
	remoteAddr := remote + ":12345"
	tests := []struct {
		name       string
		trustProxy string
		cf         string
		realIP     string
		xff        string
		want       string
	}{
		// 合法公网: 保持原有优先级 CF -> X-Real-IP -> XFF 首项
		{"public CF accepted", "on", "8.8.8.8", "", "", "8.8.8.8"},
		{"public X-Real-IP accepted", "on", "", "1.1.1.1", "", "1.1.1.1"},
		{"public XFF first accepted", "on", "", "", "8.8.8.8, 10.0.0.1", "8.8.8.8"},
		{"invalid CF falls back X-Real-IP", "on", "not-an-ip", "1.1.1.1", "", "1.1.1.1"},
		{"public IPv6 accepted", "on", "2606:4700:4700::1111", "", "", "2606:4700:4700::1111"},
		{"no headers uses remote", "on", "", "", "", remote},
		// 非公网: 丢弃回落 RemoteAddr
		{"private CF falls back", "on", "10.8.28.200", "", "", remote},
		{"loopback CF falls back", "on", "127.0.0.1", "", "", remote},
		{"private X-Real-IP falls back", "on", "", "192.168.1.10", "", remote},
		{"private XFF falls back", "on", "", "", "10.8.28.200", remote},
		{"loopback XFF falls back", "on", "", "", "127.0.0.1", remote},
		{"XFF private first does not skip to public", "on", "", "", "10.8.28.200, 8.8.8.8", remote},
		{"private CF does not fall through to X-Real-IP", "on", "10.8.28.200", "1.1.1.1", "", remote},
		{"private CF does not fall through to XFF", "on", "127.0.0.1", "", "8.8.8.8", remote},
		{"link-local CF falls back", "on", "169.254.169.254", "", "", remote},
		{"CGNAT CF falls back", "on", "100.64.0.1", "", "", remote},
		{"documentation CF falls back", "on", "203.0.113.1", "", "", remote},
		{"IPv6 ULA falls back", "on", "fc00::1", "", "", remote},
		{"IPv6 link-local falls back", "on", "fe80::1", "", "", remote},
		{"IPv6 documentation falls back", "on", "2001:db8::1", "", "", remote},
		{"IPv4-mapped private falls back", "on", "::ffff:10.8.28.200", "", "", remote},
		// trust_proxy off: 忽略一切代理头
		{"trust_proxy off ignores public CF", "off", "8.8.8.8", "1.1.1.1", "8.8.4.4", remote},
	}
	g := &Guard{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://example.com/", nil)
			r.RemoteAddr = remoteAddr
			if tt.cf != "" {
				r.Header.Set("CF-Connecting-IP", tt.cf)
			}
			if tt.realIP != "" {
				r.Header.Set("X-Real-IP", tt.realIP)
			}
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}
			cfg := Config{TrustProxyHeaders: tt.trustProxy}
			if got := g.getClientIP(r, cfg); got != tt.want {
				t.Errorf("getClientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestServeHTTP_WhitelistBypassPrevented 真实 HTTP 端到端测试:
// whiteip.rule 同时包含内网 IP 10.8.28.200 与公网 IP 8.8.8.8。
// 修复前: 外部请求伪造 X-Forwarded-For: 10.8.28.200 命中 whiteip → 直接放行攻击请求。
// 修复后: 非公网代理头被丢弃回落 remote_addr → 攻击请求仍被 WAF 拦截;
//
//	公网 XFF 8.8.8.8 保持原有信任语义仍可命中白名单。
func TestServeHTTP_WhitelistBypassPrevented(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"config.json": fmt.Sprintf(`{
			"waf_enable": "on",
			"trust_proxy_headers": "on",
			"log_dir": %q,
			"white_url_check": "off",
			"white_ip_check": "on",
			"white_ua_check": "off",
			"black_ip_check": "off",
			"url_check": "on",
			"url_args_check": "off",
			"user_agent_check": "off",
			"header_check": "off",
			"cookie_check": "off",
			"cc_check": "off",
			"post_check": "off",
			"referer_check": "off",
			"file_upload_check": "off",
			"waf_output": "html",
			"waf_redirect_url": ""
		}`, dir),
		"whiteip.rule": "10.8.28.200\n8.8.8.8\n",
		"url.rule":     `\/solr\/`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	g := &Guard{
		RuleDir:   dir,
		ruleCache: NewRuleCache(dir),
		ccStore:   NewMemoryStore(),
		logger:    NewWAFLogger(dir),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = g.ServeHTTP(w, r, caddyhttpHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		})))
	}))
	defer srv.Close()

	do := func(path, xff string) int {
		req, err := http.NewRequest("GET", srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// 伪造私网 XFF 命中 whiteip: 必须回落 remote_addr, 攻击请求仍被拦
	if code := do("/solr/admin", "10.8.28.200"); code != http.StatusForbidden {
		t.Errorf("伪造内网 XFF 白名单攻击请求: got %d, want 403 (白名单穿透未被阻止)", code)
	}
	// 公网 XFF 白名单: 保持原有信任语义, 放行
	if code := do("/solr/admin", "8.8.8.8"); code != http.StatusOK {
		t.Errorf("公网 XFF 白名单请求: got %d, want 200", code)
	}
	// 正常请求: 不受影响
	if code := do("/hello", "10.8.28.200"); code != http.StatusOK {
		t.Errorf("正常请求: got %d, want 200", code)
	}
}
