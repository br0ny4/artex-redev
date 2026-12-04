package server

// 规范 8.4：报告后清理测试产物。
//
// 这条要求原来只写在 policy.yaml 里（artifacts.purge_after_report），没有任何执行点。
// 交付层是唯一碰文件系统的地方，所以清理放在 server：判定层只声明策略，
// 这里负责"真的删"以及"删得安全"。
//
// 三条硬约束：
//  1. 必须显式触发（POST + confirm），GET 生成报告不产生副作用；
//  2. 只删授权产物目录里、超过保留期的普通文件，不跟随符号链接，绝不删根目录本身；
//  3. 目录不能是平台自己的工作目录或它的祖先——否则一次配置错误就把仓库删了。

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/br0ny4/artex-redev/policy"
)

type purgePlan struct {
	Dir       string   `json:"dir"`
	GraceDays int      `json:"grace_days"`
	Files     []string `json:"files"`          // 将要删的文件（相对目录）
	Bytes     int64    `json:"bytes"`          // 将要释放的字节
	Recent    int      `json:"skipped_recent"` // 还在保留期内
	Symlinks  int      `json:"skipped_symlinks"`
}

type purgeResult struct {
	Purged      int      `json:"purged"`
	Bytes       int64    `json:"bytes"`
	Errors      []string `json:"errors,omitempty"`
	RemovedDirs []string `json:"removed_dirs,omitempty"`
}

// requirePurgeEnabled 把"域包是否允许清理、目录是否安全"这两步集中在一处，
// 供端点与报告提示复用。
func (s *Server) requirePurgeEnabled() (dir string, graceDays int, err error) {
	eng := policy.Default()
	if eng == nil {
		return "", 0, errors.New("规范执行层未启用：没有授权上下文，也就没有可清理的产物目录")
	}
	art := eng.Artifacts()
	if strings.TrimSpace(art.Dir) == "" {
		return "", 0, errors.New("域包没有声明 artifacts.dir，平台不知道产物放在哪")
	}
	if !art.PurgeAfterReport {
		return "", 0, errors.New("域包未声明 artifacts.purge_after_report：报告后不清理产物")
	}
	abs, err := filepath.Abs(art.Dir)
	if err != nil {
		return "", 0, fmt.Errorf("解析产物目录失败: %w", err)
	}
	if err := checkPurgeDirSafe(abs); err != nil {
		return "", 0, err
	}
	if fi, statErr := os.Stat(abs); statErr != nil {
		return "", 0, fmt.Errorf("产物目录不可用: %w", statErr)
	} else if !fi.IsDir() {
		return "", 0, fmt.Errorf("产物路径不是目录: %s", abs)
	}
	if art.PurgeGraceDays < 0 {
		art.PurgeGraceDays = 0
	}
	return abs, art.PurgeGraceDays, nil
}

// checkPurgeDirSafe 拒绝"删了会出事"的目录。这是防手滑，不是防恶意：
// 恶意用户能改配置，但改完至少要被这里拦一次。
func checkPurgeDirSafe(abs string) error {
	if abs == string(filepath.Separator) {
		return errors.New("拒绝清理根目录")
	}
	parts := strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator))
	if len(parts) < 2 {
		return fmt.Errorf("拒绝清理系统一级目录: %s", abs)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if abs == home {
			return errors.New("拒绝清理家目录（请配置具体的产物子目录）")
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("读取平台工作目录失败: %w", err)
	}
	if abs == cwd {
		return errors.New("产物目录不能是平台自身工作目录")
	}
	if strings.HasPrefix(cwd+string(filepath.Separator), abs+string(filepath.Separator)) {
		return fmt.Errorf("产物目录 %s 是平台工作目录的祖先，拒绝清理（会把平台一起删掉）", abs)
	}
	return nil
}

// planPurge 只读遍历，算清"会删什么"。dry_run 与真实清理共用这一段，
// 避免预览与执行两套逻辑分叉。
func planPurge(dir string, graceDays int, now time.Time) (purgePlan, []string, error) {
	plan := purgePlan{Dir: dir, GraceDays: graceDays}
	cutoff := now.Add(-time.Duration(graceDays) * 24 * time.Hour)
	var dirs []string
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// 读不到的路径不阻止清理其它内容，但要记下来。
			plan.Files = append(plan.Files, "!"+path)
			return nil
		}
		if path == dir {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			plan.Files = append(plan.Files, "!"+path)
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// 不跟随链接：删链接本身不影响目标，但"清理"不该碰我们没数过的东西。
			plan.Symlinks++
			return nil
		}
		if info.IsDir() {
			dirs = append(dirs, path)
			return nil
		}
		if !info.Mode().IsRegular() {
			plan.Symlinks++
			return nil
		}
		if info.ModTime().After(cutoff) {
			plan.Recent++
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		plan.Files = append(plan.Files, rel)
		plan.Bytes += info.Size()
		return nil
	})
	if walkErr != nil {
		return plan, dirs, walkErr
	}
	sort.Strings(plan.Files)
	// 深目录先删，才能把空目录一起收掉。
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	return plan, dirs, nil
}

func executePurge(dir string, plan purgePlan, dirs []string) purgeResult {
	res := purgeResult{}
	for _, rel := range plan.Files {
		if strings.HasPrefix(rel, "!") {
			res.Errors = append(res.Errors, "读取失败，跳过: "+strings.TrimPrefix(rel, "!"))
			continue
		}
		path := filepath.Join(dir, rel)
		info, err := os.Lstat(path)
		if err != nil {
			res.Errors = append(res.Errors, path+": "+err.Error())
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// 规划与执行之间被换成链接：不删。
			res.Errors = append(res.Errors, path+": 已被替换为符号链接，跳过")
			continue
		}
		if err := os.Remove(path); err != nil {
			res.Errors = append(res.Errors, path+": "+err.Error())
			continue
		}
		res.Purged++
		res.Bytes += info.Size()
	}
	// 只删"因为清理而变空"的目录：非空目录 os.Remove 会失败，正好跳过。
	for _, d := range dirs {
		if err := os.Remove(d); err == nil {
			res.RemovedDirs = append(res.RemovedDirs, d)
		}
	}
	return res
}

// purgeArtifacts 是 POST /api/policy/artifacts/purge 的实现。
//
// 请求体：{"dry_run": true} 只预览；真实清理需要 {"confirm":"PURGE"}，
// 这是为了让"删掉测试产物"这件事至少有一次明确的意图表达。
func (s *Server) purgeArtifacts(w http.ResponseWriter, r *http.Request) {
	dir, graceDays, err := s.requirePurgeEnabled()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var body struct {
		DryRun  bool   `json:"dry_run"`
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "解析请求失败: "+err.Error())
		return
	}
	plan, dirs, err := planPurge(dir, graceDays, time.Now())
	if err != nil {
		writeErr(w, 500, "清点产物目录失败: "+err.Error())
		return
	}
	if body.DryRun {
		writeJSON(w, 200, map[string]any{
			"dry_run": true, "dir": dir, "grace_days": graceDays,
			"files": plan.Files, "bytes": plan.Bytes,
			"skipped_recent": plan.Recent, "skipped_symlinks": plan.Symlinks,
		})
		return
	}
	if !strings.EqualFold(strings.TrimSpace(body.Confirm), "PURGE") {
		writeErr(w, 400, `真实清理需要 confirm:"PURGE"（先 dry_run:true 看清楚会删什么）`)
		return
	}
	res := executePurge(dir, plan, dirs)
	// 写进同一条审计链：谁在什么时候清了哪个目录、删了多少。
	policy.Emit(policy.Event{
		TS: time.Now(), Source: "L5-purge", Action: "allow", Rule: "artifacts_purged",
		Path: dir,
		Reason: fmt.Sprintf("报告后清理：删除 %d 个文件（%d 字节），保留期内跳过 %d 个，错误 %d 条",
			res.Purged, res.Bytes, plan.Recent, len(res.Errors)),
	})
	writeJSON(w, 200, map[string]any{
		"dir": dir, "grace_days": graceDays,
		"purged": res.Purged, "bytes": res.Bytes,
		"skipped_recent": plan.Recent, "skipped_symlinks": plan.Symlinks,
		"removed_dirs": len(res.RemovedDirs), "errors": res.Errors,
	})
}

// purgePendingNotice 给报告正文用的提醒：报告已生成，但规范 8.4 的清理还没做。
// 返回空串表示不适用（域包没开清理）。
func purgePendingNotice() string {
	eng := policy.Default()
	if eng == nil {
		return ""
	}
	art := eng.Artifacts()
	if !art.PurgeAfterReport || strings.TrimSpace(art.Dir) == "" {
		return ""
	}
	return fmt.Sprintf(
		"> 规范 8.4：报告已生成。请清理测试产物目录 `%s`（保留期 %d 天）："+
			"先 `POST /api/policy/artifacts/purge {\"dry_run\":true}` 核对，再 `{\"confirm\":\"PURGE\"}` 执行。\n",
		art.Dir, art.PurgeGraceDays)
}
