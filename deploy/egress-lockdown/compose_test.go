package egresslockdown

// L2 出网收口的"默认化"结构断言：
// docker-compose.yml / docker-compose.local.yml 必须默认把 artex/postgres 只挂在 internal 网络，
// 唯一有外网的是 egress（squid），且代理环境变量指向它。
// 这不是端到端网络验证（那要起容器，见 verify.sh），但能把"谁把 networks 改回默认 bridge 了"钉死在 CI。

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"gopkg.in/yaml.v3"
)

type composeService struct {
	Image       string            `yaml:"image"`
	Networks    []string          `yaml:"networks"`
	Environment map[string]string `yaml:"environment"`
}

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
	Networks map[string]struct {
		Internal bool `yaml:"internal"`
	} `yaml:"networks"`
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, me, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller 失败")
	}
	// deploy/egress-lockdown → 仓库根
	return filepath.Dir(filepath.Dir(filepath.Dir(me)))
}

func loadCompose(t *testing.T, name string) composeFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), name))
	if err != nil {
		t.Fatalf("读 %s: %v", name, err)
	}
	var c composeFile
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("解析 %s: %v", name, err)
	}
	return c
}

func sorted(ss []string) []string {
	out := append([]string(nil), ss...)
	sort.Strings(out)
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDefaultComposeIsLockedDown(t *testing.T) {
	for _, name := range []string{"docker-compose.yml", "docker-compose.local.yml"} {
		c := loadCompose(t, name)

		artex, ok := c.Services["artex"]
		if !ok {
			t.Fatalf("%s: 缺少 artex 服务", name)
		}
		if !equal(sorted(artex.Networks), []string{"internal"}) {
			t.Errorf("%s: artex.networks = %v，应只挂 internal（默认 L2 收口）", name, artex.Networks)
		}
		// 允许两种写法：直写默认值，或 ${VAR:-默认值} 插值（默认必须指向 egress）。
		wantProxy := []string{"http://egress:3128", "${ARTEX_GLOBAL_PROXY:-http://egress:3128}"}
		if got := artex.Environment["ARTEX_GLOBAL_PROXY"]; got != wantProxy[0] && got != wantProxy[1] {
			t.Errorf("%s: ARTEX_GLOBAL_PROXY = %q，应默认指向 http://egress:3128", name, got)
		}
		wantLLM := []string{"http://egress:3128", "${ARTEX_LLM_PROXY:-http://egress:3128}"}
		if got := artex.Environment["ARTEX_LLM_PROXY"]; got != wantLLM[0] && got != wantLLM[1] {
			t.Errorf("%s: ARTEX_LLM_PROXY = %q，应默认指向 http://egress:3128", name, got)
		}

		pg, ok := c.Services["postgres"]
		if !ok {
			t.Fatalf("%s: 缺少 postgres 服务", name)
		}
		if !equal(sorted(pg.Networks), []string{"internal"}) {
			t.Errorf("%s: postgres.networks = %v，应只挂 internal", name, pg.Networks)
		}

		eg, ok := c.Services["egress"]
		if !ok {
			t.Fatalf("%s: 缺少唯一的出口容器 egress", name)
		}
		if eg.Image == "" {
			t.Errorf("%s: egress 没有 image", name)
		}
		if !equal(sorted(eg.Networks), []string{"egress", "internal"}) {
			t.Errorf("%s: egress.networks = %v，应同时挂 internal 与 egress", name, eg.Networks)
		}

		net, ok := c.Networks["internal"]
		if !ok || !net.Internal {
			t.Errorf("%s: networks.internal.internal 必须为 true（无默认路由）", name)
		}
		if _, ok := c.Networks["egress"]; !ok {
			t.Errorf("%s: 缺少 networks.egress", name)
		}
	}
}

func TestOpenEgressOverlayActuallyOpens(t *testing.T) {
	c := loadCompose(t, "deploy/egress-lockdown/docker-compose.open-egress.yml")
	for _, svc := range []string{"artex", "postgres"} {
		s, ok := c.Services[svc]
		if !ok {
			t.Fatalf("opt-out 文件缺少 %s", svc)
		}
		hasOpen := false
		for _, n := range s.Networks {
			if n == "open" {
				hasOpen = true
			}
		}
		if !hasOpen {
			t.Errorf("opt-out 后 %s 应挂上 open 网络（才有直连出网），实际 %v", svc, s.Networks)
		}
	}
	if n, ok := c.Networks["open"]; !ok || n.Internal {
		t.Errorf("opt-out 的 open 网络必须存在且非 internal")
	}
}

func TestLegacyShimKeepsSameTopology(t *testing.T) {
	c := loadCompose(t, "deploy/egress-lockdown/docker-compose.egress.yml")
	if !equal(sorted(c.Services["artex"].Networks), []string{"internal"}) {
		t.Errorf("兼容 shim 的 artex.networks 应与默认一致，实际 %v", c.Services["artex"].Networks)
	}
	if _, ok := c.Services["egress"]; !ok {
		t.Errorf("兼容 shim 应仍声明 egress")
	}
	// README 与 compose 都提到的白名单示例必须存在（曾缺失过）。
	if _, err := os.Stat(filepath.Join(repoRoot(t), "deploy/egress-lockdown/squid-allowlist.conf")); err != nil {
		t.Errorf("squid-allowlist.conf 应存在: %v", err)
	}
}

// TestScriptsParse 用 bash -n 做语法检查：verify.sh 与 netns-egress.sh 没法在 CI 里起网络，
// 但至少不能是"写完从没跑过的脚本"。verify.sh 在默认 compose 栈上实跑过（见 README 验收记录）。
func TestScriptsParse(t *testing.T) {
	root := repoRoot(t)
	for _, name := range []string{"deploy/egress-lockdown/verify.sh", "deploy/egress-lockdown/netns-egress.sh"} {
		p := filepath.Join(root, name)
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("缺少脚本 %s: %v", name, err)
		}
		if st.Mode()&0o111 == 0 {
			t.Errorf("%s 应可执行（chmod +x）", name)
		}
		out, err := exec.Command("bash", "-n", p).CombinedOutput()
		if err != nil {
			t.Errorf("%s 语法错误: %v\n%s", name, err, out)
		}
	}
}
