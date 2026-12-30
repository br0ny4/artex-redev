// Package detecteval 是蓝队域的最小「检测规则回放」引擎：把一条 Sigma 风格的
// 规则跑在本地 JSONL 日志样本上，回答"这条规则会不会命中、命中哪几行、条件
// 写得对不对"。
//
// 为什么要有它：写规则最怕的不是"没想起来"，而是"规则跑了但其实没生效"——
// 字段名拼错、selection 写错、条件永远为假，报告里却写着"可检出"。回放让
// 平台自己用样本日志跑一遍，命中行号是可复算的证据。
//
// 只覆盖 Sigma 的子集：selection 字段映射/列表、|contains / |startswith /
// |endswith / |re / |all 修饰符、and / or / not / 括号、`1 of selection*` /
// `any of` / `all of` / `all of them`。超出子集的写法直接报错，而不是悄悄
// 当成"不命中"（那会把写错的规则伪装成误报）。
package detecteval

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Logsource 只做展示与来源标注，不参与匹配（没有后端数据源可路由）。
type Logsource struct {
	Category string `yaml:"category" json:"category,omitempty"`
	Product  string `yaml:"product" json:"product,omitempty"`
	Service  string `yaml:"service" json:"service,omitempty"`
}

// Rule 是一条 Sigma 风格规则。
type Rule struct {
	Title     string         `yaml:"title" json:"title"`
	ID        string         `yaml:"id" json:"id,omitempty"`
	Level     string         `yaml:"level" json:"level,omitempty"`
	Status    string         `yaml:"status" json:"status,omitempty"`
	Logsource Logsource      `yaml:"logsource" json:"logsource"`
	Detection map[string]any `yaml:"detection" json:"detection"`
	Condition string         `yaml:"condition" json:"condition"`

	expr      condNode
	selectors map[string]bool
	names     []string
}

// Match 是一条命中的日志（Line 为 1 起始的行号）。
type Match struct {
	Line  int            `json:"line"`
	Event map[string]any `json:"event"`
}

// Result 是一次回放的结果。
type Result struct {
	Total   int     `json:"total"`
	Matched int     `json:"matched"`
	Matches []Match `json:"matches"`
}

var allowedModifiers = map[string]bool{
	"contains": true, "startswith": true, "endswith": true, "re": true, "all": true,
}

// ParseRule 解析并校验一条规则：必须有 title、detection、condition；
// condition 只能引用 detection 里存在（或通配匹配到）的选择器；修饰符只认白名单。
func ParseRule(data []byte) (*Rule, error) {
	var r Rule
	if err := yaml.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("YAML 解析失败：%w", err)
	}
	r.Title = strings.TrimSpace(r.Title)
	if r.Title == "" {
		return nil, errors.New("规则缺少 title")
	}
	if len(r.Detection) == 0 {
		return nil, errors.New("规则缺少 detection 段")
	}
	// Sigma 原生写法把 condition 放在 detection 里；也接受顶层 condition 字段。
	if r.Condition == "" {
		if v, ok := r.Detection["condition"].(string); ok {
			r.Condition = v
		}
	}
	r.Condition = strings.TrimSpace(r.Condition)
	if r.Condition == "" {
		return nil, errors.New("规则缺少 condition（例如 selection and not filter）")
	}
	r.selectors = map[string]bool{}
	for name := range r.Detection {
		if name == "timeframe" || name == "condition" {
			continue
		}
		r.names = append(r.names, name)
		r.selectors[name] = true
	}
	if len(r.names) == 0 {
		return nil, errors.New("detection 里没有任何选择器（selection/filter）")
	}
	for _, name := range r.names {
		if err := validateSelector(r.Detection[name]); err != nil {
			return nil, fmt.Errorf("选择器 %s：%w", name, err)
		}
	}
	p := &parser{toks: tokenize(r.Condition), selectors: r.selectors, names: r.names}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("condition 在 %q 处有多余内容（检查 and/or/not 与括号）", p.toks[p.pos])
	}
	r.expr = expr
	return &r, nil
}

func validateSelector(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for spec, want := range x {
			parts := strings.Split(spec, "|")
			if strings.TrimSpace(parts[0]) == "" {
				return fmt.Errorf("字段名为空：%q", spec)
			}
			for _, m := range parts[1:] {
				if !allowedModifiers[m] {
					return fmt.Errorf("不支持的修饰符 |%s（支持 contains/startswith/endswith/re/all）", m)
				}
			}
			if err := validateValues(want); err != nil {
				return err
			}
		}
		return nil
	case []any:
		if len(x) == 0 {
			return errors.New("列表为空")
		}
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				if err := validateSelector(m); err != nil {
					return err
				}
				continue
			}
			if err := validateScalar(item); err != nil {
				return err
			}
		}
		return nil
	default:
		return errors.New("selection 必须是字段映射（field: value）或映射列表")
	}
}

func validateValues(want any) error {
	if list, ok := want.([]any); ok {
		for _, w := range list {
			if err := validateScalar(w); err != nil {
				return err
			}
		}
		return nil
	}
	return validateScalar(want)
}

func validateScalar(v any) error {
	switch v.(type) {
	case nil:
		return errors.New("匹配值不能为空（null）")
	case map[string]any, []any:
		return errors.New("匹配值不能是嵌套结构")
	}
	return nil
}

// ParseJSONL 把 JSONL 文本解析成日志事件；空行忽略，非法行报出行号。
func ParseJSONL(data []byte) ([]map[string]any, error) {
	var out []map[string]any
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("第 %d 行不是合法 JSON 对象：%v", i+1, err)
		}
		if ev == nil {
			return nil, fmt.Errorf("第 %d 行不是 JSON 对象", i+1)
		}
		out = append(out, ev)
	}
	return out, nil
}

// Eval 用规则回放日志。返回的 Matches 保留全部命中；调用方负责截断展示。
func (r *Rule) Eval(logs []map[string]any) (Result, error) {
	if r == nil || r.expr == nil {
		return Result{}, errors.New("规则未解析：先调用 ParseRule")
	}
	res := Result{Total: len(logs)}
	for i, ev := range logs {
		if r.expr.eval(r, ev) {
			res.Matched++
			res.Matches = append(res.Matches, Match{Line: i + 1, Event: ev})
		}
	}
	return res, nil
}

// ---------------- condition 解析 ----------------

type condNode interface {
	eval(r *Rule, ev map[string]any) bool
}

type identNode struct{ name string }

func (n identNode) eval(r *Rule, ev map[string]any) bool { return r.matchSelector(n.name, ev) }

type notNode struct{ child condNode }

func (n notNode) eval(r *Rule, ev map[string]any) bool { return !n.child.eval(r, ev) }

type andNode struct{ kids []condNode }

func (n andNode) eval(r *Rule, ev map[string]any) bool {
	for _, k := range n.kids {
		if !k.eval(r, ev) {
			return false
		}
	}
	return true
}

type orNode struct{ kids []condNode }

func (n orNode) eval(r *Rule, ev map[string]any) bool {
	for _, k := range n.kids {
		if k.eval(r, ev) {
			return true
		}
	}
	return false
}

// quantNode 表示 `1 of selection*` / `any of them` / `all of selection*`。
type quantNode struct {
	atLeast int  // 0 表示 any
	all     bool // all of
	pattern string
}

func (n quantNode) eval(r *Rule, ev map[string]any) bool {
	hits := 0
	for _, name := range r.names {
		if !matchPattern(n.pattern, name) {
			continue
		}
		if r.matchSelector(name, ev) {
			hits++
		}
	}
	if n.all {
		total := 0
		for _, name := range r.names {
			if matchPattern(n.pattern, name) {
				total++
			}
		}
		return total > 0 && hits == total
	}
	if n.atLeast > 0 {
		return hits >= n.atLeast
	}
	return hits > 0
}

func matchPattern(pattern, name string) bool {
	if pattern == "them" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == name
}

type parser struct {
	toks      []string
	pos       int
	selectors map[string]bool
	names     []string
}

func tokenize(s string) []string {
	var out []string
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(' || c == ')':
			out = append(out, string(c))
			i++
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\n\r()", rune(s[j])) {
				j++
			}
			out = append(out, s[i:j])
			i = j
		}
	}
	return out
}

func (p *parser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}

func (p *parser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *parser) parseOr() (condNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	kids := []condNode{left}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		kids = append(kids, right)
	}
	if len(kids) == 1 {
		return kids[0], nil
	}
	return orNode{kids: kids}, nil
}

func (p *parser) parseAnd() (condNode, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	kids := []condNode{left}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		kids = append(kids, right)
	}
	if len(kids) == 1 {
		return kids[0], nil
	}
	return andNode{kids: kids}, nil
}

func (p *parser) parseNot() (condNode, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		child, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return notNode{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (condNode, error) {
	tok := p.next()
	if tok == "" {
		return nil, errors.New("condition 不完整（缺少选择器或右括号）")
	}
	if tok == "(" {
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, errors.New("condition 括号不匹配（缺少 )）")
		}
		return inner, nil
	}
	if tok == ")" {
		return nil, errors.New("condition 括号不匹配（多余的 )）")
	}
	low := strings.ToLower(tok)
	if low == "and" || low == "or" {
		return nil, fmt.Errorf("condition 在 %q 处缺少左侧或右侧表达式", tok)
	}
	// quantifier: N of ..., any of ..., all of ...
	if low == "any" || low == "all" || (len(tok) > 0 && tok[0] >= '1' && tok[0] <= '9') {
		n := 0
		mode := low
		if low != "any" && low != "all" {
			v, err := strconv.Atoi(tok)
			if err != nil {
				return nil, fmt.Errorf("condition 无法解析的计数 %q", tok)
			}
			n = v
			mode = ""
		}
		if !strings.EqualFold(p.peek(), "of") {
			return nil, fmt.Errorf("condition 在 %q 处应为 `N of 选择器模式`（缺少 of）", tok)
		}
		p.next()
		pat := p.next()
		if pat == "" || pat == "(" || pat == ")" {
			return nil, fmt.Errorf("condition 在 %q of 之后缺少选择器模式", tok)
		}
		matched := false
		for _, name := range p.names {
			if matchPattern(pat, name) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("condition 引用了不存在的选择器模式：%q", pat)
		}
		return quantNode{atLeast: n, all: mode == "all", pattern: pat}, nil
	}
	if !p.selectors[tok] {
		return nil, fmt.Errorf("condition 引用了不存在的选择器：%q", tok)
	}
	return identNode{name: tok}, nil
}

// ---------------- 选择器匹配 ----------------

func (r *Rule) matchSelector(name string, ev map[string]any) bool {
	v, ok := r.Detection[name]
	if !ok {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		return matchMap(x, ev)
	case []any:
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				if matchMap(m, ev) {
					return true
				}
				continue
			}
			if matchKeyword(item, ev) {
				return true
			}
		}
		return false
	}
	return false
}

func matchMap(m map[string]any, ev map[string]any) bool {
	for spec, want := range m {
		parts := strings.Split(spec, "|")
		if !matchField(parts[0], parts[1:], want, ev) {
			return false
		}
	}
	return true
}

// matchField 判断一条 `field|mod1|mod2: 值` 是否命中。
func matchField(field string, mods []string, want any, ev map[string]any) bool {
	val, ok := lookup(ev, field)
	if !ok {
		return false
	}
	all := false
	for _, m := range mods {
		if m == "all" {
			all = true
		}
	}
	if list, isList := want.([]any); isList {
		if all {
			if len(list) == 0 {
				return false
			}
			for _, w := range list {
				if !matchOne(val, w, mods) {
					return false
				}
			}
			return true
		}
		for _, w := range list {
			if matchOne(val, w, mods) {
				return true
			}
		}
		return false
	}
	return matchOne(val, want, mods)
}

func matchOne(val, want any, mods []string) bool {
	if arr, ok := val.([]any); ok {
		for _, x := range arr {
			if matchOne(x, want, mods) {
				return true
			}
		}
		return false
	}
	hay := scalarString(val)
	needle := scalarString(want)
	hasMod := false
	for _, m := range mods {
		switch m {
		case "all":
			continue
		case "contains":
			hasMod = true
			if !strings.Contains(strings.ToLower(hay), strings.ToLower(needle)) {
				return false
			}
		case "startswith":
			hasMod = true
			if !strings.HasPrefix(strings.ToLower(hay), strings.ToLower(needle)) {
				return false
			}
		case "endswith":
			hasMod = true
			if !strings.HasSuffix(strings.ToLower(hay), strings.ToLower(needle)) {
				return false
			}
		case "re":
			hasMod = true
			re, err := regexp.Compile(needle)
			if err != nil || !re.MatchString(hay) {
				return false
			}
		}
	}
	if !hasMod {
		return strings.EqualFold(hay, needle)
	}
	return true
}

func matchKeyword(want any, ev map[string]any) bool {
	needle := strings.ToLower(scalarString(want))
	if needle == "" {
		return false
	}
	for _, v := range ev {
		if strings.Contains(strings.ToLower(scalarString(v)), needle) {
			return true
		}
	}
	return false
}

// lookup 支持点号路径（a.b.c）；先试完整键名（日志字段本身可能带点）。
func lookup(ev map[string]any, field string) (any, bool) {
	if v, ok := ev[field]; ok {
		return v, true
	}
	parts := strings.Split(field, ".")
	var cur any = ev
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func scalarString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(v)
	}
}
