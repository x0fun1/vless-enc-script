package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const repository = "x0fun1/vless-enc-script"
const upstream = "XTLS/Xray-core"
const version = "0.5.1"

const shortcut = "/usr/local/bin/VENC"

// A relative link follows both the legacy launcher and atomic tool updates.
func menuShortcut(path string, install bool) error {
	target := filepath.Base(cli)
	if install {
		err := os.Symlink(target, path)
		if !os.IsExist(err) {
			return err
		}
	}
	link, err := os.Readlink(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || link != target {
		if install {
			return fmt.Errorf("%s 已被占用，保留原文件", path)
		}
		return nil
	}
	if !install {
		return os.Remove(path)
	}
	return nil
}

func ensureShortcut() {
	if err := menuShortcut(shortcut, true); err != nil {
		fmt.Fprintln(os.Stderr, "大写入口不可用，请输入 venc。", err)
	}
}

func (c *console) updateManager() error {
	r, e := latest(repository)
	if e != nil {
		return e
	}
	if !strings.HasPrefix(r.Tag, "venc-v") {
		return errors.New("尚未发布 Go 版 venc")
	}
	if e = c.confirm("更新管理工具至 " + r.Tag + "，保留已安装的 Xray"); e != nil {
		return e
	}
	data, e := download(repository, r, "venc-linux-"+runtime.GOARCH)
	if e != nil {
		return e
	}
	dir, e := os.MkdirTemp(lib, ".update-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "venc")
	if e = atomic(p, data, 0755); e != nil {
		return e
	}
	reported, e := runCore(p, "version")
	if e != nil || reported != "venc "+strings.TrimPrefix(r.Tag, "venc-v") {
		return errors.New("管理工具版本校验失败")
	}
	target := cli
	if exists(lib + "/venc") {
		target = lib + "/venc"
	}
	if e = atomic(target, data, 0755); e != nil {
		return e
	}
	ensureShortcut()
	fmt.Fprintln(c.out, "已更新，请重新运行 venc。")
	return leave
}

const maxDownload = 128 << 20

var releaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

type asset struct {
	Name   string
	Digest string
	URL    string `json:"browser_download_url"`
}
type release struct {
	Tag               string `json:"tag_name"`
	Assets            []asset
	Draft, Prerelease bool
}

func get(url string) ([]byte, error) {
	client := http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 6 {
			return errors.New("不安全的重定向")
		}
		return nil
	}}
	var failure error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * time.Second)
		}
		r, e := client.Get(url)
		if e != nil {
			failure = e
			continue
		}
		if r.StatusCode != 200 {
			r.Body.Close()
			failure = fmt.Errorf("GitHub HTTP %d", r.StatusCode)
			if r.StatusCode < 500 {
				break
			}
			continue
		}
		data, e := io.ReadAll(io.LimitReader(r.Body, maxDownload+1))
		r.Body.Close()
		if len(data) > maxDownload {
			return nil, errors.New("下载文件过大")
		}
		if e == nil {
			return data, nil
		}
		failure = e
	}
	return nil, fmt.Errorf("下载失败 %s (%w)", url, failure)
}
func latest(repo string) (release, error) {
	var r release
	data, e := get("https://api.github.com/repos/" + repo + "/releases/latest")
	if e != nil {
		return r, e
	}
	if json.Unmarshal(data, &r) != nil || r.Draft || r.Prerelease || !releaseTag.MatchString(strings.TrimPrefix(r.Tag, "venc-")) {
		return r, errors.New("无法识别正式版本")
	}
	return r, nil
}
func download(repo string, r release, name string) ([]byte, error) {
	url := "https://github.com/" + repo + "/releases/download/" + r.Tag + "/" + name
	for _, file := range r.Assets {
		if file.Name == name && file.URL == url {
			data, e := get(url)
			if e != nil {
				return nil, e
			}
			if file.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(data)) {
				return nil, errors.New("GitHub SHA-256 摘要缺失或不匹配")
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("未找到 %s，当前正式版可能尚未提供 Go 工具", name)
}
func extractCore(data []byte) ([]byte, error) {
	archive, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return nil, e
	}
	for _, f := range archive.File {
		if f.Name != "xray" || !f.Mode().IsRegular() {
			continue
		}
		src, e := f.Open()
		if e != nil {
			return nil, e
		}
		defer src.Close()
		b, e := io.ReadAll(io.LimitReader(src, maxDownload+1))
		if e != nil || len(b) > maxDownload || len(b) == 0 {
			return nil, errors.New("Xray 归档无效")
		}
		return b, nil
	}
	return nil, errors.New("压缩包缺少 xray")
}
func fetchCore(r release) ([]byte, error) {
	name := map[string]string{"amd64": "Xray-linux-64.zip", "arm64": "Xray-linux-arm64-v8a.zip"}[runtime.GOARCH]
	if name == "" {
		return nil, errors.New("仅支持 amd64 和 arm64")
	}
	data, e := download(upstream, r, name)
	if e != nil {
		return nil, e
	}
	return extractCore(data)
}

type replacement struct {
	path string
	data []byte
	mode os.FileMode
}

// Snapshot before writing. On failure restore every previous file before restarting any services.
func replaceFiles(files []replacement, apply func() error) error {
	var saved []replacement
	for _, f := range files {
		old := replacement{path: f.path}
		info, e := os.Lstat(f.path)
		if e == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("拒绝覆盖非常规文件 %s", f.path)
			}
			old.mode = info.Mode().Perm()
			old.data, e = os.ReadFile(f.path)
			if e != nil {
				return e
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		saved = append(saved, old)
	}
	rollback := func(i int, cause error) error {
		for j := i - 1; j >= 0; j-- {
			old := saved[j]
			var err error
			if old.data == nil {
				err = os.Remove(old.path)
			} else {
				err = atomic(old.path, old.data, old.mode)
			}
			cause = errors.Join(cause, err)
		}
		return cause
	}
	for i, f := range files {
		if e := atomic(f.path, f.data, f.mode); e != nil {
			return rollback(i, e)
		}
	}
	if e := apply(); e != nil {
		err := rollback(len(files), e)
		return errors.Join(err, apply())
	}
	return nil
}
func coreVersion(path string) (string, error) {
	text, e := runCore(path, "version")
	if e != nil {
		return "", e
	}
	parts := strings.Fields(text)
	if len(parts) < 2 || parts[0] != "Xray" || !releaseTag.MatchString("v"+parts[1]) {
		return "", errors.New("无法识别 Xray 版本")
	}
	return "v" + parts[1], nil
}
func deploy(data []byte, expected string, install bool) error {
	all, e := loadNodes(nodes)
	if e != nil {
		return e
	}
	var files []replacement
	if data != nil {
		dir, e := os.MkdirTemp(lib, ".core-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(dir)
		test := filepath.Join(dir, "xray")
		if e = atomic(test, data, 0755); e != nil {
			return e
		}
		ver, e := coreVersion(test)
		if e != nil {
			return e
		}
		if expected != "" && expected != ver {
			return errors.New("核心版本和发布版本不符")
		}
		fmt.Println("Xray", ver)
		// Exercise the actual key generator and parser even before the first node exists.
		probe := Node{Mode: direct, Listen: "127.0.0.1", Address: "127.0.0.1", Port: 18080}
		if e = probe.generate(test, false); e != nil {
			return e
		}
		if _, e = prepare(test, dir, probe); e != nil {
			return e
		}
		for _, n := range all {
			if e = checkConfig(test, filepath.Join(n.dir(), "config.json")); e != nil {
				return fmt.Errorf("%s 校验失败，保留旧核心 (%w)", n.ID(), e)
			}
			if _, e = prepare(test, dir, n); e != nil {
				return e
			}
		}
		files = append(files, replacement{core, data, 0755})
	}
	if install {
		self, e := os.Executable()
		if e != nil {
			return e
		}
		b, e := os.ReadFile(self)
		if e != nil {
			return e
		}
		files = append(files, replacement{template, []byte(unitText), 0644})
		// 0.4.x executes "bash /usr/local/bin/venc" after an upgrade.
		old, e := os.ReadFile(cli)
		if e == nil && bytes.HasPrefix(old, []byte("#!")) {
			if bytes.Contains(old, []byte("vless-rust")) && !exists(lib+"/previous-menu") {
				files = append(files, replacement{lib + "/previous-menu", old, 0700})
			} else if !bytes.Contains(old, []byte(lib+"/venc")) && !bytes.Contains(old, []byte("vless-rust")) {
				return errors.New("已有其他 venc 脚本，停止覆盖")
			}
			files = append(files, replacement{lib + "/venc", b, 0755}, replacement{cli, []byte("#!/bin/sh\nexec " + lib + "/venc \"$@\"\n"), 0755})
		} else {
			files = append(files, replacement{cli, b, 0755})
		}
	}
	live := running(all)
	return replaceFiles(files, func() error {
		if install {
			if e := system("daemon-reload"); e != nil {
				return e
			}
		}
		if data != nil {
			return startRunning(live)
		}
		return nil
	})
}
func installLocal(path string, install bool) error {
	var data []byte
	var e error
	var ver string
	if path != "" {
		data, e = os.ReadFile(path)
	} else if !install || !exists(core) {
		var r release
		r, e = latest(upstream)
		if e == nil {
			ver = r.Tag
			data, e = fetchCore(r)
		}
	} else {
		_, e = coreVersion(core)
	}
	if e != nil {
		return e
	}
	if e = deploy(data, ver, install); e != nil {
		return e
	}
	if install {
		ensureShortcut()
	}
	return nil
}
func uninstall(all []Node) error {
	for _, n := range all {
		if err := deleteNode(n); err != nil {
			return err
		}
	}
	if e := menuShortcut(shortcut, false); e != nil {
		return e
	}
	for _, name := range []string{template, core, lib + "/venc", cli} {
		if exists(name) {
			if e := os.Remove(name); e != nil {
				return e
			}
		}
	}
	if exists(lib + "/previous-menu") {
		if e := os.Rename(lib+"/previous-menu", cli); e != nil {
			return e
		}
	}
	return system("daemon-reload")
}
