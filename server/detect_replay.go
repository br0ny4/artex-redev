package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/br0ny4/artex-redev/detecteval"
	"github.com/br0ny4/artex-redev/policy"
)

// 蓝队检测工程域：把一条 Sigma 风格规则回放到本地 JSONL 日志样本上。
//
//	POST /api/detect/replay
//	{"rule": "<Sigma YAML>", "log_path": "evidence/auth.jsonl", "max_matches": 20}
//
// 这不是"扫描器"，只是一个确定性的匹配器：给结果 = 命中行号 + 总数，让
// "规则能检出"从声明变成可复算的证据。读哪个文件由 policy 的 scope.local_paths
// 目录清单授权（blue-detect / source-audit 等离线域包），未启用规范执行层时
// 直接拒绝——不能变成任意文件读取入口。
const (
	detectReplayMaxRuleBytes = 256 << 10
	detectReplayMaxLogBytes  = 64 << 20
	detectReplayDefaultShow  = 20
	detectReplayMaxShow      = 100
)

type detectReplayRequest struct {
	Rule       string `json:"rule"`
	LogPath    string `json:"log_path"`
	MaxMatches int    `json:"max_matches"`
}

func (s *Server) replayDetectionRule(w http.ResponseWriter, r *http.Request) {
	var req detectReplayRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, detectReplayMaxRuleBytes+8192)).Decode(&req); err != nil {
		writeErr(w, 400, "解析请求失败："+err.Error())
		return
	}
	if len(req.Rule) > detectReplayMaxRuleBytes {
		writeErr(w, 413, "规则太大（上限 256 KB）")
		return
	}
	req.Rule = strings.TrimSpace(req.Rule)
	req.LogPath = strings.TrimSpace(req.LogPath)
	if req.Rule == "" {
		writeErr(w, 400, "缺少 rule（Sigma 风格规则的 YAML 原文）")
		return
	}
	if req.LogPath == "" {
		writeErr(w, 400, "缺少 log_path（JSONL 日志文件，一行一条 JSON 事件）")
		return
	}

	// 路径授权：以 scope.local_paths 为目录清单（与源码位置核对同一套 helper）。
	if policy.Default() == nil {
		writeErr(w, 409, "检测规则回放需要先启用规范执行层（scope.local_paths 授权日志目录）：未配置 ARTEX_ENGAGEMENT_FILE 时不能读任意本地文件")
		return
	}
	roots := localScopeRoots()
	if len(roots) == 0 {
		writeErr(w, 403, "当前域包没有目录清单授权（scope.local_paths 为空），不能读日志文件")
		return
	}
	abs, root, ok := resolveInRoots(req.LogPath, roots)
	if !ok {
		writeErr(w, 403, "日志路径不在授权目录清单内（scope.local_paths）："+req.LogPath)
		return
	}
	st, err := os.Stat(abs)
	if err != nil || st.IsDir() {
		writeErr(w, 404, "日志文件不存在或不是普通文件："+req.LogPath)
		return
	}
	if st.Size() > detectReplayMaxLogBytes {
		writeErr(w, 413, fmt.Sprintf("日志文件太大（%.1f MB，上限 64 MB）", float64(st.Size())/(1<<20)))
		return
	}

	rule, err := detecteval.ParseRule([]byte(req.Rule))
	if err != nil {
		writeErr(w, 400, "规则解析失败："+err.Error())
		return
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		writeErr(w, 500, "读取日志文件失败："+err.Error())
		return
	}
	logs, err := detecteval.ParseJSONL(data)
	if err != nil {
		writeErr(w, 400, "日志解析失败："+err.Error())
		return
	}
	res, err := rule.Eval(logs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	limit := req.MaxMatches
	if limit <= 0 {
		limit = detectReplayDefaultShow
	}
	if limit > detectReplayMaxShow {
		limit = detectReplayMaxShow
	}
	shown := res.Matches
	truncated := false
	if len(shown) > limit {
		shown = shown[:limit]
		truncated = true
	}
	if shown == nil {
		shown = []detecteval.Match{}
	}
	writeJSON(w, 200, map[string]any{
		"rule": map[string]any{
			"title": rule.Title, "id": rule.ID, "level": rule.Level,
			"logsource": rule.Logsource, "condition": rule.Condition,
		},
		"path": abs, "scope_root": root,
		"total": res.Total, "matched": res.Matched,
		"matches": shown, "matches_truncated": truncated,
	})
}
