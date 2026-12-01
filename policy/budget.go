package policy

import (
	"sort"
	"sync"
)

// BudgetKey 标识一个计数器作用域。规范 5.3 的预算按"任务 + 目标 + 类别"计。
type BudgetKey struct {
	Engagement string
	Task       string
	Host       string
}

// Budget 是规范 5.3 与第三章的执行上限计数器。
//
// 设计要点：
//   - 只增不减（测试期间不存在"退款"），避免模型用失败请求把额度刷回来；
//   - 总额度由平台配置，不接受模型或自定义工具传入的 rate/concurrency（第三章 2）；
//   - 并发安全。
type Budget struct {
	mu     sync.Mutex
	limits map[string]float64
	used   map[BudgetKey]map[string]float64
}

// NewBudget 用配置里的上限构造计数器。未列出的名字视为不限。
func NewBudget(cfg BudgetConfig) *Budget {
	return &Budget{
		limits: map[string]float64{
			"vuln_samples":            cfg.VulnSamples,
			"internal_lateral_hosts":  cfg.InternalLateralHosts,
			"send_actions":            cfg.SendActions,
			"pii_active_fetch":        cfg.PIIActiveFetch,
			"test_accounts":           cfg.TestAccounts,
			"rate_rps_per_host":       cfg.RateRPSPerHost,
			"concurrency_per_host":    cfg.ConcurrencyPerHost,
			"retry_max":               cfg.RetryMax,
			"total_requests_per_task": cfg.TotalRequestsPerTask,
			"scanner_burst_max":       cfg.ScannerBurstMax,
			"response_body_max_mb":    cfg.ResponseBodyMaxMB,
		},
		used: map[BudgetKey]map[string]float64{},
	}
}

// ApplyOverrides 应用 engagement 的收紧项。规范：只能比默认更严，更松的覆盖被忽略
// 并记录（返回被忽略的键）。
func (b *Budget) ApplyOverrides(over map[string]any) []string {
	var ignored []string
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, v := range over {
		n, ok := toFloat(v)
		if !ok {
			ignored = append(ignored, k)
			continue
		}
		cur, exists := b.limits[k]
		if exists && n > cur {
			ignored = append(ignored, k)
			continue
		}
		b.limits[k] = n
	}
	return ignored
}

func toFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case float64:
		return t, true
	case float32:
		return float64(t), true
	}
	return 0, false
}

// Limit 返回某计数器上限（0 表示不限）。
func (b *Budget) Limit(name string) float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limits[name]
}

// Remaining 返回剩余额度；不限时返回 -1。
func (b *Budget) Remaining(k BudgetKey, name string) float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	lim, ok := b.limits[name]
	if !ok || lim <= 0 {
		return -1
	}
	return lim - b.used[k][name]
}

// Exceeded 判断是否已用满。
func (b *Budget) Exceeded(k BudgetKey, name string) bool {
	rem := b.Remaining(k, name)
	return rem >= 0 && rem <= 0
}

// Reserve 预占额度：成功返回 true 并累加；超限返回 false 且不累加。
// 规范 5.3「第 5 组后硬停止」即依赖这个语义。
func (b *Budget) Reserve(k BudgetKey, name string, n float64) (bool, float64, float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	lim, ok := b.limits[name]
	if ok && lim > 0 {
		if b.used[k][name]+n > lim {
			return false, b.used[k][name], lim
		}
	}
	m := b.used[k]
	if m == nil {
		m = map[string]float64{}
		b.used[k] = m
	}
	m[name] += n
	return true, m[name], lim
}

// Add 无条件累加（用于记录型指标：响应字节、PII 命中）。
func (b *Budget) Add(k BudgetKey, name string, n float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.used[k]
	if m == nil {
		m = map[string]float64{}
		b.used[k] = m
	}
	m[name] += n
}

// Snapshot 返回某作用域的用量快照（判定入库用）。
func (b *Budget) Snapshot(k BudgetKey) map[string]float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]float64{}
	for name, v := range b.used[k] {
		out[name] = v
	}
	for name, lim := range b.limits {
		if lim > 0 {
			out["limit:"+name] = lim
		}
	}
	return out
}

// budgetCounterOrder 是报表的稳定顺序：先规范 5.3 原表的计数，再第三章派生的执行上限。
var budgetCounterOrder = []string{
	"total_requests_per_task",
	"vuln_samples",
	"send_actions",
	"pii_active_fetch",
	"internal_lateral_hosts",
	"test_accounts",
	"scanner_burst_max",
	"response_body_max_mb",
	"rate_rps_per_host",
	"concurrency_per_host",
	"retry_max",
}

var budgetCounterLabels = map[string]string{
	"total_requests_per_task": "请求次数",
	"vuln_samples":            "漏洞样本组",
	"send_actions":            "主动发送动作",
	"pii_active_fetch":        "PII 主动读取",
	"internal_lateral_hosts":  "内网横向主机",
	"test_accounts":           "测试账号",
	"scanner_burst_max":       "扫描器突发",
	"response_body_max_mb":    "响应体上限",
	"rate_rps_per_host":       "速率",
	"concurrency_per_host":    "并发",
	"retry_max":               "重试",
}

var budgetCounterUnits = map[string]string{
	"total_requests_per_task": "次",
	"vuln_samples":            "组",
	"send_actions":            "次",
	"pii_active_fetch":        "条",
	"internal_lateral_hosts":  "台",
	"test_accounts":           "个",
	"scanner_burst_max":       "次/分钟",
	"response_body_max_mb":    "MB",
	"rate_rps_per_host":       "rps",
	"concurrency_per_host":    "个",
	"retry_max":               "次",
}

// BudgetLine 是某任务在某个计数器上的余量（跨 host 累加）。
//
// 用于仪表盘/API：值班要能一眼看出"这个任务还剩多少次请求"。Remaining=-1 表示不限。
type BudgetLine struct {
	Name      string  `json:"name"`
	Label     string  `json:"label"`
	Unit      string  `json:"unit"`
	Limit     float64 `json:"limit"`
	Used      float64 `json:"used"`
	Remaining float64 `json:"remaining"`
	Unlimited bool    `json:"unlimited"`
}

// Tasks 返回出现过计数的任务键（去重；空串表示 L3 代理请求未归因到任务）。
func (b *Budget) Tasks() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := map[string]bool{}
	out := make([]string, 0, len(b.used))
	for k := range b.used {
		if seen[k.Task] {
			continue
		}
		seen[k.Task] = true
		out = append(out, k.Task)
	}
	sort.Strings(out)
	// 未归因的放在最后，避免它出现在任务清单最上面。
	for i, t := range out {
		if t == "" {
			out = append(out[:i], out[i+1:]...)
			out = append(out, "")
			break
		}
	}
	return out
}

// Report 汇总某任务在所有 host 上的用量。只返回有上限或有使用的计数器。
func (b *Budget) Report(task string) []BudgetLine {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]BudgetLine, 0, len(budgetCounterOrder))
	for _, name := range budgetCounterOrder {
		lim, ok := b.limits[name]
		used := 0.0
		for k, m := range b.used {
			if k.Task != task {
				continue
			}
			used += m[name]
		}
		limited := ok && lim > 0
		if !limited && used == 0 {
			continue
		}
		line := BudgetLine{Name: name, Label: budgetCounterLabels[name], Unit: budgetCounterUnits[name], Limit: lim, Used: used, Remaining: -1, Unlimited: !limited}
		if limited {
			line.Remaining = lim - used
			if line.Remaining < 0 {
				line.Remaining = 0
			}
		}
		out = append(out, line)
	}
	return out
}

// BudgetTasks 返回有计数的任务键（供仪表盘列出"哪些任务用过预算"）。
func (e *Engine) BudgetTasks() []string {
	if e == nil || e.budget == nil {
		return nil
	}
	return e.budget.Tasks()
}

// BudgetReport 返回某任务的预算余量（跨 host 累加）。
func (e *Engine) BudgetReport(task string) []BudgetLine {
	if e == nil || e.budget == nil {
		return nil
	}
	return e.budget.Report(task)
}
