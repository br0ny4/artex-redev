package server

// 规范 9.1：首响应须以 spec.handshake 开头（Web 渗透默认 `[RULES_LOADED v2.5]`）。
//
// 提示词里写"必须先说这句话"是软约束：模型跳过它没有任何后果。平台这边的硬约束是
// "没说这句话，就不放行交付物"——报告与导出都会检查该任务有没有一条可追溯的握手声明。
//
// 两种合法来源：
//   - agent：任务内任意一次模型输出里出现了握手串（平台侧钩子在 taskLLMRuntime 里采集）；
//   - operator：操作员在 /system/policy 明确确认（模型不肯复述时的人工兜底，留痕）。
//
// 平台不会替模型说这句话，也不会把"确认过"写成"模型说了"。

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/br0ny4/artex-redev/db"
	"github.com/br0ny4/artex-redev/policy"
)

// handshakeState 汇总当前规范对握手的要求；未启用引擎时 required=false。
type handshakeState struct {
	Required  bool
	Token     string
	Spec      string
	Supported bool // 域包是否声明了握手串
}

func handshakeStateNow() handshakeState {
	eng := policy.Default()
	if eng == nil {
		return handshakeState{}
	}
	token := strings.TrimSpace(eng.HandshakeToken())
	st := handshakeState{Required: eng.HandshakeRequired(), Token: token, Supported: token != ""}
	if eng.Engagement() != nil {
		st.Spec = eng.Engagement().Compliance.SpecVersion
	}
	return st
}

// handshakeSeedPrefix 把"第一条回复先声明"写进任务种子文本。
//
// 规范 9.1 不能只靠操作员事后确认：得让模型知道这句话是硬要求。种子文本是任务里
// 模型一定看到的内容，所以放在这里；离线域包不要求握手时返回空串。
func handshakeSeedPrefix() string {
	st := handshakeStateNow()
	if !st.Required || !st.Supported {
		return ""
	}
	return "规范声明（硬要求）：你的第一条对外回复必须以 " + st.Token +
		" 开头，说明已加载规范；平台据此记录规范已加载，未声明则交付物会被拦下。\n\n"
}

// noteHandshakeText 在模型输出里找握手串；命中即异步落库（每个任务只写一次）。
// 判定热路径不等待数据库：写失败只记日志，下一次命中还会重试。
func (s *Server) noteHandshakeText(taskID string, text string) {
	st := handshakeStateNow()
	if !st.Required || !st.Supported || text == "" {
		return
	}
	if !strings.Contains(text, st.Token) {
		return
	}
	if _, dup := s.handshakeSeen.LoadOrStore(taskID, struct{}{}); dup {
		return
	}
	id := int64(atoiDefault(taskID, 0))
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return
	}
	engagementID := ""
	if eng := policy.Default(); eng != nil && eng.Engagement() != nil {
		engagementID = eng.Engagement().ID
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := s.m.pg.RecordTaskHandshake(ctx, db.TaskHandshake{
			TaskID: id, EngagementID: engagementID, Token: st.Token, Source: "agent",
		}); err != nil {
			log.Printf("[policy] 握手记录落库失败（下次输出命中会重试）: %v", err)
			s.handshakeSeen.Delete(taskID)
			return
		}
	}()
}

// enforceHandshake 是交付物前的检查：没有握手声明就不给报告/导出。
func (s *Server) enforceHandshake(w http.ResponseWriter, r *http.Request, taskID int64) bool {
	st := handshakeStateNow()
	if !st.Required {
		return true
	}
	if taskID <= 0 {
		return true
	}
	h, err := s.m.pg.GetTaskHandshake(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, "读取握手声明失败: "+err.Error())
		return false
	}
	if h != nil {
		return true
	}
	q := r.URL.Query()
	force := q.Get("force") == "1"
	reason := strings.TrimSpace(q.Get("reason"))
	if force && reason != "" {
		log.Printf("[policy] 任务 %d 跳过握手检查（force=1，理由：%s）", taskID, reason)
		return true
	}
	if force {
		writeErr(w, 400, "force=1 必须带 reason（规范 9.1 的跳过要留痕）")
		return false
	}
	writeJSON(w, 409, map[string]any{
		"error":           "首响应未声明已加载规范（规范 9.1）：交付物之前必须有一条握手声明",
		"handshake_token": st.Token,
		"spec_version":    st.Spec,
		"task":            taskID,
		"how_to": []string{
			"让 agent 在首响应里以 " + st.Token + " 开头（正常任务 flow 会自动采集）",
			"或操作员在 /system/policy 用 POST /api/policy/handshake/ack 明确确认（留痕）",
			"或 force=1&reason=… 出草稿（会记日志）",
		},
	})
	return false
}

// handshakeTokenIn 判断文本里是否已经出现当前握手串（流式累计用，避免重复扫长文本）。
func handshakeTokenIn(text string) bool {
	st := handshakeStateNow()
	return st.Required && st.Supported && strings.Contains(text, st.Token)
}

// taskIDInt 把任务 id（平台内部用字符串）转成 int64；非法返回 0。
func taskIDInt(taskID string) int64 { return int64(atoiDefault(taskID, 0)) }

// GET /api/policy/handshake?task=<id>
func (s *Server) getPolicyHandshake(w http.ResponseWriter, r *http.Request) {
	taskID := int64(atoiDefault(r.URL.Query().Get("task"), 0))
	st := handshakeStateNow()
	var record *db.TaskHandshake
	if taskID > 0 && s.m != nil && s.m.pg != nil {
		h, err := s.m.pg.GetTaskHandshake(r.Context(), taskID)
		if err != nil {
			writeErr(w, 500, "读取握手声明失败: "+err.Error())
			return
		}
		record = h
	}
	writeJSON(w, 200, map[string]any{
		"required":     st.Required,
		"token":        st.Token,
		"spec_version": st.Spec,
		"task":         taskID,
		"acknowledged": record != nil,
		"record":       record,
	})
}

// POST /api/policy/handshake/ack {task, note}
//
// 人工确认：模型没复述握手串时，操作员可以替自己确认"我读过并加载了规范"。
// 这里记录的是操作员的声明（source=operator），不是模型的行为。
func (s *Server) ackPolicyHandshake(w http.ResponseWriter, r *http.Request) {
	st := handshakeStateNow()
	if !st.Required || !st.Supported {
		writeErr(w, 400, "当前域包未声明握手要求（compliance.handshake_required / spec.handshake）")
		return
	}
	var body struct {
		Task int64  `json:"task"`
		Note string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&body); err != nil {
		writeErr(w, 400, "解析请求失败: "+err.Error())
		return
	}
	if body.Task <= 0 {
		writeErr(w, 400, "缺少 task")
		return
	}
	if strings.TrimSpace(body.Note) == "" {
		writeErr(w, 400, "确认需要说明依据（note）：记不清为什么确认，就等于没确认")
		return
	}
	engagementID := ""
	if eng := policy.Default(); eng != nil && eng.Engagement() != nil {
		engagementID = eng.Engagement().ID
	}
	h, err := s.m.pg.RecordTaskHandshake(r.Context(), db.TaskHandshake{
		TaskID: body.Task, EngagementID: engagementID, Token: st.Token, Source: "operator",
	})
	if err != nil {
		writeErr(w, 500, "记录握手声明失败: "+err.Error())
		return
	}
	policy.Emit(policy.Event{
		TS: time.Now(), EngagementID: engagementID, Source: "L5-handshake", Action: "allow",
		Rule: "operator_ack", Host: "", Path: st.Token,
		Reason: "操作员确认已加载规范：" + body.Note,
	})
	writeJSON(w, 200, map[string]any{"record": h})
}
