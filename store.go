package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	base     = "/etc/venc"
	nodes    = base + "/nodes"
	lib      = "/usr/local/lib/venc"
	core     = lib + "/xray"
	cli      = "/usr/local/bin/venc"
	template = "/etc/systemd/system/venc@.service"
	unitText = `[Unit]
Description=Venc Xray node %i
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
DynamicUser=yes
LoadCredential=node.json:/etc/venc/nodes/node-%i/config.json
ExecStart=/usr/local/lib/venc/xray run -config %d/node.json
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UMask=0077

[Install]
WantedBy=multi-user.target
`
)

func atomic(path string, data []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".venc-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func exists(path string) bool { _, err := os.Lstat(path); return !os.IsNotExist(err) }
func writeJSONFile(path string, obj any) error {
	data, e := json.MarshalIndent(obj, "", "  ")
	if e != nil {
		return e
	}
	return atomic(path, append(data, '\n'), 0600)
}
func readJSON(path string, dst any) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, 1<<20))
	if e != nil {
		return e
	}
	if len(data) == 1<<20 || json.Unmarshal(data, dst) != nil {
		return fmt.Errorf("无法读取配置 %s", path)
	}
	return nil
}
func (n Node) dir() string  { return filepath.Join(nodes, n.ID()) }
func (n Node) unit() string { return "venc@" + strings.TrimPrefix(n.ID(), "node-") + ".service" }

var nodeName = regexp.MustCompile(`^node-[a-f0-9]{32}$`)

func loadNodes(root string) ([]Node, error) {
	files, e := os.ReadDir(root)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var all []Node
	for _, f := range files {
		if !nodeName.MatchString(f.Name()) {
			continue
		}
		if !f.IsDir() {
			return nil, errors.New("节点目录无效")
		}
		var n Node
		if e := readJSON(filepath.Join(root, f.Name(), "node.json"), &n); e != nil {
			return nil, e
		}
		if n.ID() != f.Name() || n.validate() != nil {
			return nil, fmt.Errorf("节点 %s 元数据无效", f.Name())
		}
		all = append(all, n)
	}
	return all, nil
}
func prepare(core, root string, n Node) (string, error) {
	if err := n.validate(); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(root, ".pending-")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(dir)
		}
	}()
	if err = writeJSONFile(filepath.Join(dir, "node.json"), n); err != nil {
		return "", err
	}
	cfg := filepath.Join(dir, "config.json")
	if err = writeJSONFile(cfg, n.server()); err != nil {
		return "", err
	}
	if err = checkConfig(core, cfg); err != nil {
		return "", err
	}
	link, out := n.export()
	check := filepath.Join(dir, "client.json")
	if err = writeJSONFile(check, object{"outbounds": []object{out}}); err != nil {
		return "", err
	}
	if err = checkConfig(core, check); err != nil {
		return "", err
	}
	if err = os.Remove(check); err != nil {
		return "", err
	}
	if err = atomic(filepath.Join(dir, "link.txt"), []byte(link+"\n"), 0600); err != nil {
		return "", err
	}
	ok = true
	return dir, nil
}
func system(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemctl %s 失败，检查服务日志 (%w)", strings.Join(args, " "), err)
	}
	return nil
}
func active(unit string) bool  { return system("is-active", "--quiet", unit) == nil }
func enabled(unit string) bool { return system("is-enabled", "--quiet", unit) == nil }
func start(unit string) error {
	if err := system("restart", unit); err != nil {
		return err
	}
	time.Sleep(1300 * time.Millisecond)
	if !active(unit) {
		return fmt.Errorf("%s 启动失败", unit)
	}
	return nil
}
func changeState(unit string, on, boot bool) error {
	action := "disable"
	if boot {
		action = "enable"
	}
	if enabled(unit) != boot {
		if e := system(action, unit); e != nil {
			return e
		}
	}
	if on {
		return start(unit)
	}
	return system("stop", unit)
}
func startRunning(all []Node) error {
	var result error
	for _, n := range all {
		result = errors.Join(result, start(n.unit()))
	}
	return result
}
func running(all []Node) []Node {
	var out []Node
	for _, n := range all {
		if active(n.unit()) {
			out = append(out, n)
		}
	}
	return out
}
func available(port int, all []Node) bool {
	if port < 1 || port > 65535 {
		return false
	}
	for _, n := range all {
		if n.Port == port {
			return false
		}
	}
	l, e := net.Listen("tcp", ":"+strconv.Itoa(port))
	if e != nil {
		return false
	}
	l.Close()
	return true
}
func create(n Node) error {
	if exists(n.dir()) {
		return errors.New("节点已存在")
	}
	dir, e := prepare(core, nodes, n)
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	if e = os.Rename(dir, n.dir()); e != nil {
		return e
	}
	if e = changeState(n.unit(), true, true); e != nil {
		if stop := changeState(n.unit(), false, false); stop != nil {
			return errors.Join(e, stop)
		}
		return errors.Join(e, os.RemoveAll(n.dir()))
	}
	return nil
}
func deleteNode(n Node) error {
	if e := changeState(n.unit(), false, false); e != nil {
		return e
	}
	return os.RemoveAll(n.dir())
}
func runLog(program string, args ...string) error {
	cmd := exec.Command(program, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
func preferIPv4(all []Node, on bool) error {
	var files []replacement
	for _, n := range all {
		n.IPv4 = on
		dir, err := prepare(core, nodes, n)
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		for _, name := range []string{"node.json", "config.json"} {
			b, e := os.ReadFile(filepath.Join(dir, name))
			if e != nil {
				return e
			}
			files = append(files, replacement{filepath.Join(n.dir(), name), b, 0600})
		}
	}
	live := running(all)
	return replaceFiles(files, func() error { return startRunning(live) })
}
