package caddyguard

// 规则级端到端测试: 加载 rule-config/combo.jsonl 全量规则 (与生产/公共库完全一致),
// 用 httptest 请求矩阵直接验证 caddy 引擎对每条 CVE 规则的真实求值。
// 排除了传统检测器 (fileext/url.rule BlackExt 等) 的遮蔽效应——186 旧二进制 E2E 中
// aspx 请求被 BlackExt 先拦导致 combo 命中情况不可见, 本测试补上该视角。
//
// 与 nginx 侧 test/test_combo_uri_rules.py 的用例一一对应, 验证双引擎语义一致。
//
// 运行: go test -run TestE2EComboRules -v

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const e2eRulesPath = "rule-config/combo.jsonl"

func loadE2ERules(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(e2eRulesPath)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", e2eRulesPath, err)
	}
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		t.Fatal("combo.jsonl 无活跃规则")
	}
	return strings.Join(kept, "\n")
}

func TestE2EComboRules(t *testing.T) {
	g := newComboTestGuard(t, loadE2ERules(t))
	cfg := DefaultConfig()
	cfg.ScoreBlockThreshold = 0 // SCORE 无实际规则, 保持无拦截

	type tc struct {
		name      string
		meth      string
		path      string
		body      string
		block     bool
		forcePath string // 非空时手工注入 URL.Path (模拟前置反代不解码 %uXXXX 也不拒绝的场景)
	}
	cases := []tc{
		// ===== CVE-2026-105519: cookieless token /(x( + ../? 穿越形态 =====
		{"105519 单编码%3f(解码出字面?)", "GET", "/(x(1))/winsxs/..%3f.aspx", "", true, ""},
		{"105519 双编码%253f(解码一次剩字面%3f)", "GET", "/(x(1))/winsxs/..%253f.aspx", "", true, ""},
		{"105519 短形态", "GET", "/(x(1))/..%3f", "", true, ""},
		{"105519 负例 正常aspx", "GET", "/(x(abc))/default.aspx", "", false, ""},
		{"105519 负例 cookieless无穿越", "GET", "/(x(1))/normal/path", "", false, ""},
		// ===== CVE-2026-142748 NemesIIS r1: .aspx + /.../ 多点段 =====
		{"NemesIIS r1 多点段穿越", "GET", "/x/.../winsxs/t.aspx", "", true, ""},
		{"NemesIIS r1 负例 非aspx", "GET", "/x/.../t.html", "", false, ""},
		{"NemesIIS r1 负例 四点", "GET", "/x/....aspx", "", false, ""},
		// ===== NemesIIS r2: cookieless token /(x( + ... =====
		{"NemesIIS r2 cookieless+...", "GET", "/(X(123))/...?/p.aspx", "", true, ""},
		{"NemesIIS r2 负例 无...", "GET", "/(x(1))/p.aspx", "", false, ""},
		{"NemesIIS r2 负例 S形cookieless(防误伤)", "GET", "/(S(123))/...?/p.aspx", "", false, ""},
		// ===== NemesIIS r3: 引号/行分隔符编码分层 =====
		{"NemesIIS r3 字面引号", "GET", "/page.aspx%22", "", true, ""},          // 单编码: 服务端解码后引擎见字面 "
		{"NemesIIS r3 双编码残留%22", "GET", "/page.aspx%2522", "", true, ""},    // 双编码: 引擎见字面 %22
		{"NemesIIS r3 IIS %u编码%u0022", "GET", "/page.aspx", "", true, "/page.aspx%u0022"},  // Go 入口拒 %u, 手工注入模拟不拒的前置反代
		{"NemesIIS r3 字面单引号", "GET", "/page.aspx%27", "", true, ""},
		{"NemesIIS r3 双编码残留%27", "GET", "/page.aspx%2527", "", true, ""},
		{"NemesIIS r3 IIS %u编码%u0027", "GET", "/page.aspx", "", true, "/page.aspx%u0027"},
		{"NemesIIS r3 字面换行", "GET", "/page.aspx%0ax", "", true, ""},
		{"NemesIIS r3 双编码残留%0a", "GET", "/page.aspx%250ax", "", true, ""},
		{"NemesIIS r3 IIS %u编码%u000a", "GET", "/page.aspx", "", true, "/page.aspx%u000a"},
		{"NemesIIS r3 负例 %u0041(=A非触发字符)", "GET", "/page.aspx", "", false, "/page.aspx%u0041"},
		{"NemesIIS r3 负例 正常aspx", "GET", "/normal.aspx", "", false, ""},
		{"NemesIIS r3 负例 非aspx引号", "GET", "/img/a.png%22", "", false, ""},
		// ===== CVE-2026-89283: wppbm 未认证批量改密 (POST body) =====
		{"wppbm 攻击请求", "POST", "/wp-admin/admin-post.php",
			"option_page=wppbm_general&wppbm_general[add_to_all]=on&wppbm_general[my_password]=attackerpw", true, ""},
		{"wppbm 负例 同页其他操作", "POST", "/wp-admin/admin-post.php",
			"option_page=wppbm_general&other=1", false, ""},
	}

	for _, c := range cases {
		r := httptest.NewRequest(c.meth, c.path, strings.NewReader(c.body))
		if c.forcePath != "" {
			r.URL.Path = c.forcePath // Go 入口拒 %u (invalid URL escape), 手工注入模拟不拒的前置反代
		}
		if c.body != "" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		blocked := runComboRequest(g, cfg, r)
		if blocked != c.block {
			t.Errorf("%-44s %s %s: 期望 block=%v, 实际 %v",
				c.name, c.meth, c.path, c.block, blocked)
		}
	}
}
