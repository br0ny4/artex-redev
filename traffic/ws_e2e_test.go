package traffic

// WebSocket 出口的端到端验收：起真实录制代理 → gorilla 客户端经代理连 WS 目标 →
// 断言连接与帧落 SQLite 索引、带删除语义的客户端帧被标 denied（并计审计），
// 以及 WSS 握手在范围外时被 403 挡下（不升级）。
//
// 测试目标用 127.0.0.1 上的 httptest 服务。回环在正式策略里属于"内网段默认拒"，
// 所以允许路径的夹具把 127.0.0.0/8 从 internal_cidrs_deny 里拿掉并在 scope.ips
// 中授权——只改测试夹具，正式域包的策略不变。

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/br0ny4/artex-redev/policy"
	"github.com/gorilla/websocket"
)

// installWSPolicy 安装一个带 WS 能力的 web-pentest 引擎。
// allowLoopback=true：授权 127.0.0.1（用于"帧被记录、破坏性帧被拒"的用例）；
// false：范围只有 in-scope.example.com（用于"范围外 WSS 握手被 403 挡下"的用例。
func installWSPolicy(t *testing.T, allowLoopback bool) {
	t.Helper()
	cfg, err := policy.PackConfig("web-pentest")
	if err != nil {
		t.Fatalf("PackConfig: %v", err)
	}
	if allowLoopback {
		kept := cfg.Scope.InternalCIDRsDeny[:0:0]
		for _, c := range cfg.Scope.InternalCIDRsDeny {
			if strings.HasPrefix(c, "127.") || c == "::1/128" {
				continue
			}
			kept = append(kept, c)
		}
		cfg.Scope.InternalCIDRsDeny = kept
	}
	now := time.Now()
	eng := &policy.Engagement{
		ID:      "E2E-WS-001",
		Client:  "示例客户",
		Title:   "WS 出口验收",
		AuthSHA: strings.Repeat("0", 64),
		Window: policy.Window{
			StartsAt: now.Add(-time.Hour).Format(time.RFC3339),
			EndsAt:   now.Add(time.Hour).Format(time.RFC3339),
		},
		Scope:      policy.EngScope{IPs: []string{"127.0.0.1"}},
		Accounts:   []policy.Account{{ID: "ta-1", Username: "pentest_a"}},
		Report:     policy.EngReport{Channel: "https://report.example.com/E2E-WS-001"},
		Artifacts:  policy.Artifacts{Dir: "./artifacts/E2E-WS-001"},
		Compliance: policy.EngCompliance{SpecVersion: "2.5", Handshake: "[RULES_LOADED v2.5]"},
	}
	if !allowLoopback {
		eng.Scope = policy.EngScope{Domains: []string{"in-scope.example.com"}}
	}
	e, err := policy.New(cfg, nil, eng, policy.NewNetResolver(time.Minute))
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	prev := policy.Install(e)
	t.Cleanup(func() { policy.Install(prev) })
}

// wsTestMux 是一个最小 WebSocket 服务：连上先发 welcome，之后原样回显。
func wsTestMux() *http.ServeMux {
	up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.WriteMessage(websocket.TextMessage, []byte(`{"type":"welcome"}`))
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			_ = c.WriteMessage(mt, msg)
		}
	})
	return mux
}

func waitWSConnections(t *testing.T, tr *Traffic) []WSConnection {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		conns, err := tr.WSConnections(10)
		if err == nil && len(conns) > 0 {
			return conns
		}
		if time.Now().After(deadline) {
			t.Fatalf("3s 内没有 WS 连接落库：conns=%v err=%v", conns, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestWSFramesRecordedAndDestructiveFrameDenied(t *testing.T) {
	installWSPolicy(t, true)
	srv := httptest.NewServer(wsTestMux())
	defer srv.Close()

	tr, err := Open(t.TempDir(), freeAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() {
		if err := tr.Start(); err != nil {
			t.Logf("proxy start 返回：%v", err)
		}
	}()
	if err := waitProxyUp(t, strings.TrimPrefix(tr.ProxyAddr(), "http://")); err != nil {
		t.Fatal(err)
	}

	pu, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	dialer := &websocket.Dialer{Proxy: http.ProxyURL(pu), HandshakeTimeout: 5 * time.Second}
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	c, resp, err := dialer.Dial(u, nil)
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		t.Fatalf("经代理连 WS 失败（status=%d）：%v", code, err)
	}
	defer c.Close()

	// 1) 读 welcome（s2c）
	if _, m, err := c.ReadMessage(); err != nil || !strings.Contains(string(m), "welcome") {
		t.Fatalf("没读到 welcome：err=%v msg=%q", err, string(m))
	}
	// 2) 良性 ping（c2s + echo）
	if err := c.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadMessage(); err != nil {
		t.Fatal(err)
	}
	// 3) 带删除语义的客户端帧：应被判定为 deny 并标在记录上。
	if err := c.WriteMessage(websocket.TextMessage, []byte(`{"action":"delete","id":1}`)); err != nil {
		t.Fatal(err)
	}
	_, _, _ = c.ReadMessage()
	_ = c.Close()

	conns := waitWSConnections(t, tr)
	// 等 WebSocketEnd 钩子把 closed_at 写进来再关代理：否则 handler 的后台写会和
	// tr.Close / TempDir 清理撞上（directory not empty 的已知竞态）。
	deadline := time.Now().Add(2 * time.Second)
	for {
		cs, _ := tr.WSConnections(10)
		if len(cs) > 0 && cs[0].ClosedAt > 0 {
			conns = cs
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("WS 结束钩子未在 2s 内落地（closed_at=0）")
		}
		time.Sleep(20 * time.Millisecond)
	}
	conn := conns[0]
	if conn.Host != "127.0.0.1" {
		t.Fatalf("连接 host=%q want 127.0.0.1", conn.Host)
	}
	if conn.Frames < 3 {
		t.Fatalf("连接只记了 %d 帧，期望至少 3", conn.Frames)
	}
	frames, err := tr.WSFrames(conn.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	var sawC2S, sawS2C, sawDenied bool
	for _, f := range frames {
		if f.Dir == policy.WSDirClientToServer {
			sawC2S = true
		}
		if f.Dir == policy.WSDirServerToClient {
			sawS2C = true
		}
		// 只对客户端→服务端帧断言"带删除语义被拒"：服务端回显帧是响应方向，
		// 走的是响应内容判定，不是语义分级。
		if f.Dir == policy.WSDirClientToServer && strings.Contains(f.Payload, `"delete"`) {
			if !f.Denied || f.Rule != "R1_destructive" {
				t.Fatalf("带 delete 语义的客户端帧应标 denied/R1_destructive，得到 denied=%v rule=%q（reason=%s）", f.Denied, f.Rule, f.Reason)
			}
			sawDenied = true
		} else if strings.Contains(f.Payload, `"ping"`) && f.Denied {
			t.Fatalf("良性 ping 帧被误判 deny：rule=%q reason=%s", f.Rule, f.Reason)
		}
	}
	if !sawC2S || !sawS2C || !sawDenied {
		t.Fatalf("帧记录不完整：c2s=%v s2c=%v denied=%v frames=%+v", sawC2S, sawS2C, sawDenied, frames)
	}
	if conn.Denied != 1 {
		t.Fatalf("连接 denied 计数=%d want 1", conn.Denied)
	}

	// 删除主机时 WS 记录一起清掉（不留下孤儿帧）。
	if _, err := tr.DeleteHost("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if conns, err := tr.WSConnections(10); err != nil || len(conns) != 0 {
		t.Fatalf("DeleteHost 后仍有 WS 连接：%v err=%v", conns, err)
	}
	if frames, err := tr.WSFrames(conn.ID, 100); err != nil || len(frames) != 0 {
		t.Fatalf("DeleteHost 后仍有 WS 帧：%d err=%v", len(frames), err)
	}
}

func TestWSSHandshakeBlockedOutOfScope(t *testing.T) {
	installWSPolicy(t, false)
	srv := httptest.NewTLSServer(wsTestMux())
	defer srv.Close()

	tr, err := Open(t.TempDir(), freeAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() {
		if err := tr.Start(); err != nil {
			t.Logf("proxy start 返回：%v", err)
		}
	}()
	if err := waitProxyUp(t, strings.TrimPrefix(tr.ProxyAddr(), "http://")); err != nil {
		t.Fatal(err)
	}
	pu, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	dialer := &websocket.Dialer{
		Proxy:            http.ProxyURL(pu),
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true}, // 代理自签 CA
		HandshakeTimeout: 5 * time.Second,
	}
	u := "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws"
	c, resp, err := dialer.Dial(u, nil)
	if err == nil {
		c.Close()
		t.Fatal("范围外主机的 WSS 握手应被拒，实际升级成功")
	}
	if resp == nil {
		t.Fatalf("没拿到 HTTP 响应（说明不是被策略 403，而是握手失败）：%v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d want 403（err=%v）", resp.StatusCode, err)
	}
	if resp.Header.Get("X-ArtEx-Policy") == "" {
		t.Fatal("缺 X-ArtEx-Policy 头")
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "平台管控") {
		t.Fatalf("403 说明不对：%s", string(body))
	}
	// 被拒的握手也进流量索引，当审计证据。
	deadline := time.Now().Add(2 * time.Second)
	for {
		if n, err := tr.Count(); err == nil && n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("被拒的 WSS 握手没有落流量索引")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
