package traffic

// WebSocket 业务流量的记录与判定接线。
//
// go-mitmproxy 的 WebSocket 事件只给了一组无返回值的钩子（WebSocketStart /
// WebSocketMessage / WebSocketEnd），把消息转发出去用的是局部变量，所以：
//   - 帧级"拦截"做不到：能做的只有判定 + 标记 denied + 审计；
//   - 握手级可以拦：HTTPS 升级路径在 Requestheaders 钩子里，addon 把 f.Response
//     设成 403 后攻击者就不再升级（见 attacker.ServeHTTP）；明文 ws:// 走 CONNECT
//     隧道嗅探那条路径没有前置钩子，只能事后记录（文档里写明）。
//
// 记录落 SQLite 的 ws_connections / ws_frames 两张表（与 exchanges 同一索引库）。

import (
	"context"
	"database/sql"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/br0ny4/artex-redev/policy"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// wsPayloadClip 是单帧写入索引的负载上限；超出只留前缀并标 truncated。
const wsPayloadClip = 4096

// WSConnection 是一条被记录的 WebSocket 连接。
type WSConnection struct {
	ID       string `json:"id"`
	TS       int64  `json:"ts"`
	Host     string `json:"host"`
	URL      string `json:"url"`
	Path     string `json:"path"`
	Frames   int    `json:"frames"`
	Denied   int    `json:"denied"`
	ClosedAt int64  `json:"closed_at,omitempty"`
}

// WSFrameRecord 是一条 WebSocket 消息帧的记录。
type WSFrameRecord struct {
	Seq       int    `json:"seq"`
	TS        int64  `json:"ts"`
	Dir       string `json:"dir"`
	Opcode    int    `json:"opcode"`
	Size      int    `json:"size"`
	Denied    bool   `json:"denied"`
	Rule      string `json:"rule,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Payload   string `json:"payload"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Requestheaders 在 HTTPS 请求头阶段触发：只处理 WebSocket 升级请求，做握手判定。
// 范围外/时间窗外等 → 回 403 平台管控响应并落索引（与 L3 请求同法），不建立升级。
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	if !strings.EqualFold(f.Request.Header.Get("Upgrade"), "websocket") {
		return
	}
	eng := policy.Default()
	if eng == nil {
		return
	}
	host := f.Request.URL.Hostname()
	dec := eng.DecideWSHandshake(context.Background(), "", host, f.Request.URL.Path, f.Request.URL.Query())
	if dec.Action == policy.ActionAllow {
		return
	}
	if !eng.Enforcing() {
		log.Printf("[policy][warn] WS 握手 %s%s -> %s：%s", host, f.Request.URL.Path, dec.Rule, dec.Reason)
		return
	}
	f.Response = &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header: http.Header{
			"Content-Type":   []string{"text/plain; charset=utf-8"},
			"X-ArtEx-Policy": []string{dec.Rule},
			"Cache-Control":  []string{"no-store"},
		},
		Body: []byte(policyBlockMessage(dec)),
	}
	log.Printf("[policy][deny] WS 握手 %s%s -> %s：%s", host, f.Request.URL.Path, dec.Rule, dec.Reason)
	// 被拒的握手同样入流量索引，作为审计证据。
	s.t.record(f)
}

// WebSocketStart 记录连接建立。
func (s *sink) WebSocketStart(f *mproxy.Flow) {
	s.t.recordWSStart(f)
}

// WebSocketMessage 对最新一帧做判定并记录（判定结果标在帧上；帧已无法收回）。
func (s *sink) WebSocketMessage(f *mproxy.Flow) {
	s.t.recordWSMessage(f)
}

// WebSocketEnd 记录连接结束时间。
func (s *sink) WebSocketEnd(f *mproxy.Flow) {
	s.t.recordWSEnd(f)
}

func (t *Traffic) recordWSStart(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	host := f.Request.URL.Hostname()
	path := f.Request.URL.Path
	u := f.Request.URL.String()
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if _, err := t.db.Exec(`INSERT INTO ws_connections (id, ts, host, url, path, frames, denied)
		VALUES (?,?,?,?,?,0,0) ON CONFLICT(id) DO NOTHING`,
		f.Id.String(), time.Now().Unix(), host, u, path); err != nil {
		log.Printf("[traffic] 记录 WS 连接 %s 失败：%v", u, err)
	}
}

func (t *Traffic) recordWSMessage(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil || f.WebScoket == nil {
		return
	}
	msgs := f.WebScoket.Messages
	if len(msgs) == 0 {
		return
	}
	m := msgs[len(msgs)-1]
	if m == nil {
		return
	}
	host := f.Request.URL.Hostname()
	path := f.Request.URL.Path
	dir := policy.WSDirServerToClient
	if m.FromClient {
		dir = policy.WSDirClientToServer
	}
	denied := false
	rule, reason := "", ""
	if eng := policy.Default(); eng != nil {
		dec := eng.CheckWSFrame("", policy.WSFrame{
			Host: host, Path: path, Direction: dir, Opcode: m.Type, Payload: m.Content,
		})
		if dec.Action != policy.ActionAllow {
			denied = true
			rule, reason = dec.Rule, dec.Reason
			if !eng.Enforcing() {
				log.Printf("[policy][warn] WS 帧 %s%s %s -> %s：%s", host, path, dir, dec.Rule, dec.Reason)
			}
		}
	}
	payload := string(m.Content)
	truncated := false
	if len(payload) > wsPayloadClip {
		payload = payload[:wsPayloadClip]
		truncated = true
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	connID := f.Id.String()
	// 连接行兜底（WebSocketStart 理论上先到；缺了也要能记帧）。
	if _, err := t.db.Exec(`INSERT INTO ws_connections (id, ts, host, url, path, frames, denied)
		VALUES (?,?,?,?,?,0,0) ON CONFLICT(id) DO NOTHING`,
		connID, time.Now().Unix(), host, f.Request.URL.String(), path); err != nil {
		log.Printf("[traffic] 记录 WS 帧（连接兜底）失败：%v", err)
		return
	}
	var seq int
	if err := t.db.QueryRow(`SELECT COALESCE(MAX(seq),0)+1 FROM ws_frames WHERE conn_id=?`, connID).Scan(&seq); err != nil {
		log.Printf("[traffic] 记录 WS 帧（取序号）失败：%v", err)
		return
	}
	deniedInt := 0
	if denied {
		deniedInt = 1
	}
	if _, err := t.db.Exec(`INSERT INTO ws_frames (conn_id, seq, ts, dir, opcode, size, denied, rule, reason, payload, truncated)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		connID, seq, time.Now().Unix(), dir, m.Type, len(m.Content), deniedInt, rule, reason, payload, boolInt(truncated)); err != nil {
		log.Printf("[traffic] 记录 WS 帧失败：%v", err)
		return
	}
	if _, err := t.db.Exec(`UPDATE ws_connections SET frames=frames+1, denied=denied+? WHERE id=?`, deniedInt, connID); err != nil {
		log.Printf("[traffic] 更新 WS 连接计数失败：%v", err)
	}
}

func (t *Traffic) recordWSEnd(f *mproxy.Flow) {
	if f == nil {
		return
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if _, err := t.db.Exec(`UPDATE ws_connections SET closed_at=? WHERE id=?`, time.Now().Unix(), f.Id.String()); err != nil {
		log.Printf("[traffic] 记录 WS 结束失败：%v", err)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// WSConnections 返回最近记录的 WebSocket 连接（按时间倒序）。
func (t *Traffic) WSConnections(limit int) ([]WSConnection, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := t.db.Query(`SELECT id, ts, host, url, path, frames, denied, closed_at FROM ws_connections ORDER BY ts DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]WSConnection, 0, limit)
	for rows.Next() {
		var c WSConnection
		if err := rows.Scan(&c.ID, &c.TS, &c.Host, &c.URL, &c.Path, &c.Frames, &c.Denied, &c.ClosedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// WSFrames 返回某条连接的消息帧（按序号升序）。
func (t *Traffic) WSFrames(connID string, limit int) ([]WSFrameRecord, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	rows, err := t.db.Query(`SELECT seq, ts, dir, opcode, size, denied, rule, reason, payload, truncated
		FROM ws_frames WHERE conn_id=? ORDER BY seq LIMIT ?`, connID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]WSFrameRecord, 0, 16)
	for rows.Next() {
		var fr WSFrameRecord
		var denied, trunc int
		if err := rows.Scan(&fr.Seq, &fr.TS, &fr.Dir, &fr.Opcode, &fr.Size, &denied, &fr.Rule, &fr.Reason, &fr.Payload, &trunc); err != nil {
			return nil, err
		}
		fr.Denied = denied != 0
		fr.Truncated = trunc != 0
		out = append(out, fr)
	}
	return out, rows.Err()
}

// deleteWSWhere 删除匹配的 WebSocket 连接与帧（条件作用在 ws_connections 上）。
func (t *Traffic) deleteWSWhere(tx *sql.Tx, where string, args ...any) error {
	if _, err := tx.Exec(`DELETE FROM ws_frames WHERE conn_id IN (SELECT id FROM ws_connections WHERE `+where+`)`, args...); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ws_connections WHERE `+where, args...); err != nil {
		return err
	}
	return nil
}
