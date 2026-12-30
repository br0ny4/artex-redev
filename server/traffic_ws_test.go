package server

import (
	"encoding/json"
	"testing"

	"github.com/br0ny4/artex-redev/traffic"
)

// TestTrafficWSAPI 验 WebSocket 只读接口的形状（真实采集/判定链路由 traffic 包的
// e2e 用例覆盖，这里直接用 SQL 写入两条记录看 HTTP 序列化）。
func TestTrafficWSAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	tr := s.m.Traffic()
	if _, err := tr.DB().Exec(`INSERT INTO ws_connections (id, ts, host, url, path, frames, denied)
		VALUES ('wsc-api-1', 1700000000, 'app.example.com', 'wss://app.example.com/ws', '/ws', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO ws_frames (conn_id, seq, ts, dir, opcode, size, denied, rule, reason, payload)
		VALUES ('wsc-api-1', 1, 1700000000, 'c2s', 1, 26, 1, 'R1_destructive', '删除语义', '{"action":"delete"}')`); err != nil {
		t.Fatal(err)
	}

	w := request("GET", "/api/traffic/ws?limit=10", "")
	if w.Code != 200 {
		t.Fatalf("GET /api/traffic/ws status=%d body=%s", w.Code, w.Body.String())
	}
	var list struct {
		Enabled     bool                   `json:"enabled"`
		Connections []traffic.WSConnection `json:"connections"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Connections) != 1 || list.Connections[0].ID != "wsc-api-1" || list.Connections[0].Frames != 1 || list.Connections[0].Denied != 1 {
		t.Fatalf("connections=%+v", list.Connections)
	}

	w = request("GET", "/api/traffic/ws/frames?id=wsc-api-1", "")
	if w.Code != 200 {
		t.Fatalf("GET frames status=%d body=%s", w.Code, w.Body.String())
	}
	var detail struct {
		Connection *traffic.WSConnection   `json:"connection"`
		Frames     []traffic.WSFrameRecord `json:"frames"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Connection == nil || detail.Connection.ID != "wsc-api-1" {
		t.Fatalf("connection=%+v", detail.Connection)
	}
	if len(detail.Frames) != 1 || !detail.Frames[0].Denied || detail.Frames[0].Rule != "R1_destructive" {
		t.Fatalf("frames=%+v", detail.Frames)
	}

	if w := request("GET", "/api/traffic/ws/frames", ""); w.Code != 400 {
		t.Fatalf("缺 id 应 400，得到 %d", w.Code)
	}
}
