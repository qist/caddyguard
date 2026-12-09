package caddyguard

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// postAttackCheck POST body 检测
// 对应 Lua 的 post_attack_check：
//   - form-urlencoded: 解析 key/value 逐一匹配，完成后跳过 raw body 二次扫描
//   - JSON/XML/plain-text: 直接走 raw body 扫描
//   - multipart: 跳过（由 fileUploadCheck 处理）
func (g *Guard) postAttackCheck(w http.ResponseWriter, r *http.Request, cfg Config) bool {
	if cfg.PostCheck != "on" {
		return false
	}

	// 仅检查带 body 的方法（POST/PUT/PATCH/DELETE）
	// 对应 Lua: is_bodyless_method 排除 GET/HEAD/OPTIONS
	// bodyless="off" 时所有方法都扫描 body（handler.go 层已控制是否进入此函数，
	// 这里做二次防御确保非 bodyless 方法不被跳过）
	method := r.Method
	if cfg.Bodyless != "off" {
		// bodyless="on" (默认): GET/HEAD/OPTIONS 不走 body 检测
		if method == "GET" || method == "HEAD" || method == "OPTIONS" {
			return false
		}
	}

	if r.Body == nil {
		return false
	}

	// 只检测有 body 的请求
	if r.ContentLength == 0 {
		return false
	}

	// Multipart bodies are handled by fileUploadCheck. Scanning the entire
	// multipart payload with all POST rules would duplicate both the read and
	// the regex work before the upload detector reads it again.
	contentType := r.Header.Get("Content-Type")
	isFormURLEncoded := false
	isMultipartForm := false
	if contentType != "" {
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err == nil {
			if strings.EqualFold(mediaType, "multipart/form-data") {
				isMultipartForm = true
				// multipart_streaming_check == "off" 时跳过 raw body 扫描（默认）
				// 对应 Lua: if is_multipart_form and not is_multipart_streaming_enabled() then return false end
				if cfg.MultipartStreamingCheck != "on" {
					return false
				}
			}
			if strings.EqualFold(mediaType, "application/x-www-form-urlencoded") {
				isFormURLEncoded = true
			}
		}
	}

	// Load rules before touching the body. An enabled detector with an empty
	// rule file should be a true no-op and must not consume/rebuild the body.
	rules := g.ruleCache.GetRule("post.rule", cfg.RuleDir)
	if len(rules) == 0 {
		return false
	}

	// 限制读取大小（对应 Lua 的 post_body_scan_limit）
	// 超过此值的非 multipart body 直接拦截，避免只扫前半段后误放行
	postBodyScanLimit := cfg.PostBodyScanLimit
	if postBodyScanLimit <= 0 {
		postBodyScanLimit = 8388608 // 8MB 默认 (对齐 DefaultConfig)
	}

	// body 超限统一拦截: 非 multipart 与 multipart 流式扫描均适用 (对齐 Lua 修复后语义),
	// multipart 大文件只扫前半段后放行属于部分扫描 fail-open, 必须拒绝。
	// multipart streaming off 已在上方 return false, 不会到达此处
	if r.ContentLength > postBodyScanLimit {
		g.logger.Record("Deny_URL_POST_Oversize", reqURICached(r), "size:"+strconv.FormatInt(r.ContentLength, 10), "max:"+strconv.FormatInt(postBodyScanLimit, 10), g.getClientIPCached(r, cfg), r, cfg)
		if cfg.WAFEnable == "on" {
			g.wafOutput(w, cfg)
		}
		return true
	}

	// waf_enabled 缓存一次（对应 Lua 的 local waf_enabled = is_waf_enabled() == "on"）
	wafEnabled := cfg.WAFEnable == "on"

	// multipart streaming on: 完整读取 (spool, 永不截断) + 分块扫描整个 multipart body
	// 对齐 Lua post_attack_check 的 streaming 实现 (64KB chunk + 2KB overlap)
	if isMultipartForm {
		spool, err := readBodyFull(r.Body)
		r.Body.Close()
		if err != nil {
			return false
		}
		if spool.size == 0 {
			spool.Close()
			return false
		}
		// ContentLength 未知时二次确认真实大小, 超限拒绝
		if spool.size > postBodyScanLimit {
			g.logger.Record("Deny_URL_POST_Oversize", reqURICached(r), "size:"+strconv.FormatInt(spool.size, 10), "max:"+strconv.FormatInt(postBodyScanLimit, 10), g.getClientIPCached(r, cfg), r, cfg)
			spool.Close()
			if cfg.WAFEnable == "on" {
				g.wafOutput(w, cfg)
			}
			return true
		}
		rd, closeRd := spool.ReaderCloser()
		matched := scanBodyStreaming(rd, rules)
		closeRd()
		if matched != nil {
			g.logger.Record("Deny_URL_POST", reqURICached(r), "-", matched.Raw, g.getClientIPCached(r, cfg), r, cfg)
			spool.Close()
			if wafEnabled {
				g.wafOutput(w, cfg)
			}
			return true
		}
		// 恢复完整 body 供后续 handler 使用
		spool.RestoreBody(r)
		return false
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, postBodyScanLimit+1)) // +1 to detect truncation
	r.Body.Close()
	if err != nil || len(bodyBytes) == 0 {
		return false
	}

	// 截断检测：如果读取到的字节数超过限制，说明 body 大于阈值
	// 对应 Lua: file_size > post_body_scan_limit → 拦截
	if int64(len(bodyBytes)) > postBodyScanLimit {
		g.logger.Record("Deny_URL_POST_Oversize", reqURICached(r), "size:>"+strconv.FormatInt(postBodyScanLimit, 10), "max:"+strconv.FormatInt(postBodyScanLimit, 10), g.getClientIPCached(r, cfg), r, cfg)
		if cfg.WAFEnable == "on" {
			g.wafOutput(w, cfg)
		}
		return true
	}

	// 恢复 body 供后续 handler 使用（用 bytes.NewReader 避免额外的 string 拷贝）
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

	// 1. form-urlencoded: 解析 key/value 逐一匹配
	//    对应 Lua: should_parse_post_args = is_form_urlencoded
	if isFormURLEncoded {
		formValues, parseErr := url.ParseQuery(string(bodyBytes))
		if parseErr == nil && len(formValues) > 0 {
			for key, vals := range formValues {
				// 检查参数名（key）
				if key != "" {
					if matched := matchRules(key, rules, true); matched != nil {
						g.logger.Record("Deny_URL_POST", reqURICached(r), "key:"+key, matched.Raw, g.getClientIPCached(r, cfg), r, cfg)
						if wafEnabled {
							g.wafOutput(w, cfg)
						}
						return true
					}
					// 解码后匹配
					if hasEncodeMarkers(key) {
						if decoded, changed := fullDecode(key); changed {
							if matched := matchRules(decoded, rules, true); matched != nil {
								g.logger.Record("Deny_URL_POST", reqURICached(r), "key:"+key, matched.Raw, g.getClientIPCached(r, cfg), r, cfg)
								if wafEnabled {
									g.wafOutput(w, cfg)
								}
								return true
							}
						}
					}
				}

				// 检查参数值
				val := strings.Join(vals, " ")
				if val == "" {
					continue
				}
				if matched := matchRules(val, rules, true); matched != nil {
					g.logger.Record("Deny_URL_POST", reqURICached(r), val, matched.Raw, g.getClientIPCached(r, cfg), r, cfg)
					if wafEnabled {
						g.wafOutput(w, cfg)
					}
					return true
				}
				// 解码后匹配
				if hasEncodeMarkers(val) {
					if decoded, changed := fullDecode(val); changed {
						if matched := matchRules(decoded, rules, true); matched != nil {
							g.logger.Record("Deny_URL_POST", reqURICached(r), val, matched.Raw, g.getClientIPCached(r, cfg), r, cfg)
							if wafEnabled {
								g.wafOutput(w, cfg)
							}
							return true
						}
					}
				}
			}
			// 兜底：'&' 分隔符会把 &#x3c;script&#x3e; 这类实体拆散成无害片段，
			// 仅当原始 body 含实体/JS 转义标记（&# / \u / \x）时才回扫 raw body，
			// 正常表单流量不含这些标记，快速路径零额外开销
			// 对应 Lua: 原始 body 含标记时 match_rule_entry(raw) → full_decode 后重试
			rawBody := string(bodyBytes)
			if strings.Contains(rawBody, "&#") || strings.Contains(rawBody, "\\u") || strings.Contains(rawBody, "\\x") {
				rawMatched := matchRulesBytes(bodyBytes, rules, true)
				if rawMatched == nil {
					if decoded, changed := fullDecode(rawBody); changed {
						rawMatched = matchRules(decoded, rules, true)
					}
				}
				if rawMatched != nil {
					g.logger.Record("Deny_URL_POST", reqURICached(r), "-", rawMatched.Raw, g.getClientIPCached(r, cfg), r, cfg)
					if wafEnabled {
						g.wafOutput(w, cfg)
					}
					return true
				}
			}
			// form-urlencoded 已经通过 key/value 完整检测，跳过 raw body 二次扫描
			// 对应 Lua: if is_form_urlencoded and POST_ARGS_ERR ~= "truncated" then return false end
			return false
		}
		// ParseQuery 失败或空结果 → 回退到 raw body 扫描
	}

	// 2. raw body 扫描（JSON, XML, plain-text, 或 form 解析失败时回退）
	// matchRulesBytes 内置关键词预过滤：
	// 加载阶段已从每条正则规则中自动提取字面量关键词，
	// 绝大多数正常 POST body 不会命中任何关键词，直接跳过全部正则。
	if matched := matchRulesBytes(bodyBytes, rules, true); matched != nil {
		logBody := bodyBytes
		if len(logBody) > 1024 {
			logBody = logBody[:1024]
		}
		logData := string(logBody)
		if len(bodyBytes) > 1024 {
			logData += "..."
		}
		g.logger.Record("Deny_URL_POST", reqURICached(r), logData, matched.Raw, g.getClientIPCached(r, cfg), r, cfg)
		if wafEnabled {
			g.wafOutput(w, cfg)
		}
		return true
	}

	// 尝试解码后匹配（对应 Lua 的 full_decode 后匹配）
	bodyStr := string(bodyBytes)
	if hasEncodeMarkers(bodyStr) {
		if decoded, changed := fullDecode(bodyStr); changed {
			if matched := matchRules(decoded, rules, true); matched != nil {
				logData := decoded
				if len(logData) > 1024 {
					logData = logData[:1024] + "..."
				}
				g.logger.Record("Deny_URL_POST", reqURICached(r), logData, matched.Raw, g.getClientIPCached(r, cfg), r, cfg)
				if wafEnabled {
					g.wafOutput(w, cfg)
				}
				return true
			}
		}
	}

	return false
}

// scanBodyStreaming 分块流式扫描 (对应 Lua post_attack_check 的 streaming 实现):
// 64KB chunk + 2KB overlap, 每个 chunk 先 matchRulesBytes (内置关键词预过滤),
// 含编码标记时 full_decode 后重试。用于 multipart streaming on 的整 body 扫描
func scanBodyStreaming(rd io.Reader, rules []RuleEntry) *RuleEntry {
	const chunkSize = 65536
	const overlap = 2048
	var prevTail []byte
	for {
		chunk := make([]byte, chunkSize)
		n, rerr := io.ReadFull(rd, chunk)
		if n > 0 {
			data := make([]byte, 0, len(prevTail)+n)
			data = append(data, prevTail...)
			data = append(data, chunk[:n]...)
			if matched := matchRulesBytes(data, rules, true); matched != nil {
				return matched
			}
			str := string(data)
			if hasEncodeMarkers(str) {
				if decoded, changed := fullDecode(str); changed {
					if matched := matchRules(decoded, rules, true); matched != nil {
						return matched
					}
				}
			}
			if len(data) > overlap {
				prevTail = data[len(data)-overlap:]
			} else {
				prevTail = data
			}
		}
		if rerr != nil {
			break
		}
	}
	return nil
}
