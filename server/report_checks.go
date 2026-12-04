package server

// 报告出厂检查（规范 8.2 字段完整性 / 8.3 一洞一报）。
//
// 判定层（vulngate）回答"结论是否可信"，这里回答"交付物是否成型"：
//   - 8.2：域包声明的 required_fields 必须真的在 finding 里，或至少在与它对应的
//     报告段落里有交代。字段分两类——有列的（title/vuln_class/severity/evidence/summary）
//     直接查列；没有列的（repro_steps/cleanup_status…）只能查报告正文关键词。
//     后者是启发式：平台不解析 Markdown 语义，只确认"这段内容被写到了"。
//   - 8.3：一洞一报。平台无法判断两个 finding 是不是同一个洞（那需要语义理解），
//     但能发现"同一资产 + 同一漏洞类的重复条目"，这通常是拆分/重复登记的痕迹。
//
// 两条都带 force=1&reason=… 的逃生口（与准入门一致，会记日志）。

import (
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/br0ny4/artex-redev/db"
	"github.com/br0ny4/artex-redev/policy"
)

// reportFieldColumns 里是 finding 表上真有列的字段：空值即缺失。
var reportFieldColumns = map[string]func(*db.DBFinding) string{
	"title":      func(f *db.DBFinding) string { return f.Name },
	"name":       func(f *db.DBFinding) string { return f.Name },
	"vuln_class": func(f *db.DBFinding) string { return f.VulnClass },
	"severity":   func(f *db.DBFinding) string { return f.Severity },
	"evidence":   func(f *db.DBFinding) string { return f.Evidence },
	"summary":    func(f *db.DBFinding) string { return f.Summary },
}

// reportFieldSections 是无列字段在报告正文里的关键词。命中任一即视为"交代过"。
//
// 这里刻意用宽松的多关键词而不是固定标题：报告模板会变，但"复现""清理"这类词
// 几乎不会被换掉；过严会把合规报告也拦下来，那只会逼人写 force。
var reportFieldSections = map[string][]string{
	"repro_steps":            {"复现"},
	"data_minimization_note": {"数据最小化", "最小化"},
	"cleanup_status":         {"清理", "已清理", "无法清理"},
	"product_artifacts":      {"产物", "附件"},
	"rating_basis":           {"评级", "定级"},
	"impact":                 {"影响", "危害"},
	"fix_suggestion":         {"修复", "加固"},
	"description":            {"概述", "描述"},
}

// reportFieldProblem 返回一条 finding 缺失的字段说明；齐了返回空切片。
func reportFieldProblems(f *db.DBFinding, required []string) []string {
	var missing []string
	for _, field := range required {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if get, ok := reportFieldColumns[field]; ok {
			if strings.TrimSpace(get(f)) == "" {
				missing = append(missing, field)
			}
			continue
		}
		if kws, ok := reportFieldSections[field]; ok {
			body := f.Report
			if body == "" {
				missing = append(missing, field)
				continue
			}
			hit := false
			for _, kw := range kws {
				if strings.Contains(body, kw) {
					hit = true
					break
				}
			}
			if !hit {
				missing = append(missing, field)
			}
			continue
		}
		// 平台不认识的字段：报出来而不是静默跳过。自定义模板擅自加字段，
		// 会让"必填"变成一句空话，这里宁可让使用者改模板或写 force。
		missing = append(missing, field+"（平台不校验此字段，请改用支持字段或从域包模板移除）")
	}
	return missing
}

// duplicateFindingGroup 描述一组"疑似同一个洞被登记多次"的 finding。
type duplicateFindingGroup struct {
	VulnClass  string  `json:"vuln_class"`
	AssetIDs   string  `json:"asset_ids"`
	FindingIDs []int64 `json:"finding_ids"`
}

// duplicateFindings 找同一资产 + 同一漏洞类的重复条目。
//
// 资产为空的一律不判（无法确认是同一目标）；跨任务不判（不同授权范围里
// 同产品同类型的洞本来就可能是两条）。这是"疑似"，不替人下结论。
func duplicateFindings(fs []*db.DBFinding) []duplicateFindingGroup {
	type key struct {
		vulnClass string
		assets    string
	}
	groups := map[key][]int64{}
	for _, f := range fs {
		if f == nil || len(f.AssetIDs) == 0 {
			continue
		}
		ids := append([]int64(nil), f.AssetIDs...)
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = strconv.FormatInt(id, 10)
		}
		k := key{vulnClass: strings.ToLower(strings.TrimSpace(f.VulnClass)), assets: strings.Join(parts, ",")}
		groups[k] = append(groups[k], f.ID)
	}
	var out []duplicateFindingGroup
	keys := make([]string, 0, len(groups))
	byKey := map[string]key{}
	for k := range groups {
		label := k.vulnClass + "|" + k.assets
		keys = append(keys, label)
		byKey[label] = k
	}
	sort.Strings(keys)
	for _, label := range keys {
		k := byKey[label]
		ids := groups[k]
		if len(ids) < 2 || k.vulnClass == "" {
			continue
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		out = append(out, duplicateFindingGroup{VulnClass: k.vulnClass, AssetIDs: k.assets, FindingIDs: ids})
	}
	return out
}

// enforceReportChecks 在报告/导出落盘前做 8.2 + 8.3 检查。
// 与 enforceFindingGate 一样：返回 false 表示已经写过响应，调用方直接 return。
func (s *Server) enforceReportChecks(w http.ResponseWriter, r *http.Request, fs []*db.DBFinding) bool {
	eng := policy.Default()
	if eng == nil || len(fs) == 0 {
		return true
	}
	reqs := eng.ReportRequirements()
	if len(reqs.RequiredFields) == 0 && !reqs.OneFindingOneReport {
		return true
	}

	type fieldProblem struct {
		FindingID int64    `json:"finding_id"`
		Name      string   `json:"name"`
		Missing   []string `json:"missing"`
	}
	var problems []fieldProblem
	for _, f := range fs {
		if f == nil {
			continue
		}
		if missing := reportFieldProblems(f, reqs.RequiredFields); len(missing) > 0 {
			problems = append(problems, fieldProblem{FindingID: f.ID, Name: f.Name, Missing: missing})
		}
	}
	var dups []duplicateFindingGroup
	if reqs.OneFindingOneReport {
		dups = duplicateFindings(fs)
	}
	if len(problems) == 0 && len(dups) == 0 {
		return true
	}

	q := r.URL.Query()
	if q.Get("force") == "1" {
		reason := strings.TrimSpace(q.Get("reason"))
		if reason == "" {
			writeErr(w, 400, "force=1 需要同时给出 reason（说明为什么在未满足报告出厂要求时仍要出报告）")
			return false
		}
		log.Printf("[report-check] 强制放行报告检查：字段问题 %d 条、重复 %d 组，reason=%q",
			len(problems), len(dups), reason)
		return true
	}

	writeJSON(w, http.StatusConflict, map[string]any{
		"error": "报告被出厂检查拦下（规范 8.2 字段完整性 / 8.3 一洞一报）：" +
			"补齐 finding 字段与报告正文后重试；确需先出草稿用 force=1&reason=…（会记日志）。",
		"required_fields": reqs.RequiredFields,
		"field_problems":  problems,
		"duplicates":      dups,
	})
	return false
}
