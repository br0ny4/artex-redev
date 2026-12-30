package server

import (
	"net/http"
	"strings"

	"github.com/br0ny4/artex-redev/traffic"
)

// WebSocket 业务流量的只读接口（记录与判定在 traffic 包的 WebSocket 钩子里）。
//
//   - GET /api/traffic/ws?limit=N         —— 最近记录的 WebSocket 连接
//   - GET /api/traffic/ws/frames?id=<id>  —— 某条连接的消息帧（含 denied 标记）
//
// 帧级"拦截"做不到（go-mitmproxy 的 WebSocketMessage 钩子没有返回值）：被判定
// 拒绝的帧仍然发了出去，这里只是如实标记 denied/rule/reason 并已计审计。

func (s *Server) getTrafficWS(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "connections": []any{}})
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	conns, err := tr.WSConnections(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"enabled":     s.m.TrafficEnabled(),
		"connections": conns,
	})
}

func (s *Server) getTrafficWSFrames(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	frames, err := tr.WSFrames(id, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var conn *traffic.WSConnection
	if conns, err := tr.WSConnections(500); err == nil {
		for i := range conns {
			if conns[i].ID == id {
				conn = &conns[i]
				break
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"connection": conn,
		"frames":     frames,
	})
}
