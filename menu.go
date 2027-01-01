package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"
)

var canceled = errors.New("已取消")
var idle = errors.New("输入超时")
var leave = errors.New("exit")

type console struct {
	in      *bufio.Scanner
	out     io.Writer
	timeout time.Duration
}

func newConsole(in io.Reader, out io.Writer, t time.Duration) *console {
	return &console{bufio.NewScanner(in), out, t}
}
func (c *console) ask(prompt, def string) (string, error) {
	fmt.Fprint(c.out, prompt)
	if def != "" {
		fmt.Fprint(c.out, " [", def, "]")
	}
	fmt.Fprint(c.out, " > ")
	ready := make(chan bool, 1)
	go func() { ready <- c.in.Scan() }()
	timer := time.NewTimer(c.timeout)
	defer timer.Stop()
	select {
	case <-timer.C:
		return "", idle
	case ok := <-ready:
		if !ok {
			if err := c.in.Err(); err != nil {
				return "", fmt.Errorf("%w (%v)", io.EOF, err)
			}
			return "", io.EOF
		}
	}
	v := strings.TrimSpace(c.in.Text())
	if strings.EqualFold(v, "n") {
		return "", canceled
	}
	if v == "" {
		v = def
	}
	return v, nil
}
func (c *console) confirm(action string) error {
	for {
		v, e := c.ask(action+"，回车继续，N 取消", "")
		if e != nil {
			return e
		}
		if v == "" {
			return nil
		}
		fmt.Fprintln(c.out, "请直接回车，或输入 N 取消。")
	}
}
func (c *console) loop() error {
	for {
		ver, err := coreVersion(core)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.out, "\nVenc v%s  ·  Xray %s\n1. 节点管理\n2. 服务与日志\n3. 系统维护\n0. 退出\n回车使用默认值，输入 N 或 n 取消。\n", version, ver)
		err = c.action()
		switch {
		case errors.Is(err, leave), errors.Is(err, io.EOF):
			return nil
		case errors.Is(err, idle):
			fmt.Fprintf(c.out, "%.0f 秒无输入，已退出。\n", c.timeout.Seconds())
			return nil
		case err != nil:
			fmt.Fprintln(c.out, err)
		}
	}
}
func (c *console) action() error {
	group, e := c.ask("选择分类", "")
	if e != nil {
		return e
	}
	switch group {
	case "0":
		return leave
	case "1":
		fmt.Fprintln(c.out, "1. 创建节点\n2. 查看通用链接\n3. 删除节点\n4. 导出 Xray 出站 JSON\n5. 临时自定义客户端并导出")
	case "2":
		fmt.Fprintln(c.out, "1. 状态\n2. 最近日志\n3. 启动节点\n4. 停止节点\n5. 重启运行中的节点")
	case "3":
		fmt.Fprintln(c.out, "1. 更新 Xray 核心\n2. 节点出站 IP 偏好\n3. 更新 venc 管理工具\n4. 迁移旧版节点\n5. 卸载 venc 和全部托管节点")
	default:
		return errors.New("无效分类")
	}
	choice, e := c.ask("选择操作（0 返回）", "")
	if e != nil {
		return e
	}
	if choice == "0" {
		return nil
	}
	all, e := loadNodes(nodes)
	if e != nil {
		return e
	}
	key := group + "/" + choice
	switch key {
	case "1/1":
		return c.newNode(all)
	case "2/5":
		live := running(all)
		if len(live) == 0 {
			return errors.New("无运行中的节点")
		}
		if e = c.confirm(fmt.Sprintf("重启 %d 个节点", len(live))); e != nil {
			return e
		}
		return startRunning(live)
	case "3/1":
		r, err := latest(upstream)
		if err != nil {
			return err
		}
		if err = c.confirm("安装官方 Xray " + r.Tag + " 并重启运行中的节点"); err != nil {
			return err
		}
		b, err := fetchCore(r)
		if err != nil {
			return err
		}
		return deploy(b, r.Tag, false)
	case "3/2":
		v, err := c.ask("1. 优先 IPv4  2. 恢复默认（仅影响托管节点）", "")
		if err != nil {
			return err
		}
		if v != "1" && v != "2" {
			return errors.New("无效选项")
		}
		if e = c.confirm("更改出站偏好并重启运行中的节点"); e != nil {
			return e
		}
		return preferIPv4(all, v == "1")
	case "3/3":
		return c.updateManager()
	case "3/4":
		return c.migration(all)
	case "3/5":
		if e = c.confirm(fmt.Sprintf("永久删除 %d 个托管节点、密钥和独立安装的核心", len(all))); e != nil {
			return e
		}
		if e = uninstall(all); e != nil {
			return e
		}
		return leave
	}
	if len(all) == 0 {
		return errors.New("还没有托管节点")
	}
	for i, n := range all {
		state := "已停止"
		if active(n.unit()) {
			state = "运行中"
		}
		fmt.Fprintf(c.out, "%d. %s  %s  %s:%d  %s\n", i+1, n.UUID[:8], modes[n.Mode], n.Listen, n.Port, state)
	}
	prompt := "节点编号"
	if key == "1/2" {
		prompt += "（回车显示全部）"
	}
	id, e := c.ask(prompt, "")
	if e != nil {
		return e
	}
	if key == "1/2" && id == "" {
		for _, n := range all {
			c.show(n, false)
		}
		return nil
	}
	i, e := strconv.Atoi(id)
	if e != nil || i < 1 || i > len(all) {
		return errors.New("无效编号")
	}
	n := all[i-1]
	switch key {
	case "1/2":
		c.show(n, false)
	case "1/3":
		if e = c.confirm("永久删除节点 " + n.UUID[:8]); e != nil {
			return e
		}
		return deleteNode(n)
	case "1/4":
		c.show(n, true)
	case "1/5":
		if e = c.custom(&n); e != nil {
			return e
		}
		if e = n.validate(); e != nil {
			return e
		}
		c.show(n, true)
	case "2/1":
		return runLog("systemctl", "--no-pager", "status", n.unit())
	case "2/2":
		return runLog("journalctl", "--no-pager", "-n", "80", "-u", n.unit())
	case "2/3":
		return changeState(n.unit(), true, true)
	case "2/4":
		if e = c.confirm("停止节点并关闭开机启动"); e != nil {
			return e
		}
		return changeState(n.unit(), false, false)
	default:
		return errors.New("无效操作")
	}
	return nil
}
func (c *console) show(n Node, withJSON bool) {
	fmt.Fprintln(c.out, "\n"+modes[n.Mode])
	if n.Mode == cdn {
		fmt.Fprintf(c.out, "Cloudflare Tunnel 回源 http://%s:%d，保留路径 %s\n", n.Listen, n.Port, n.Path)
	}
	link, out := n.export()
	fmt.Fprintln(c.out, "通用链接（含凭据，请勿公开）\n"+link)
	if withJSON {
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(c.out, string(b))
	}
}
func (c *console) clientOptions(n *Node) error {
	if n.Mode != cdn && n.Mode != reality {
		return nil
	}
	def := map[string]string{"chrome": "1", "firefox": "2", "safari": "3"}[n.Fingerprint]
	s, e := c.ask("浏览器  1. Chrome  2. Firefox  3. Safari", def)
	if e != nil {
		return e
	}
	n.Fingerprint = map[string]string{"1": "chrome", "2": "firefox", "3": "safari"}[s]
	if n.Fingerprint == "" {
		return errors.New("无效指纹")
	}
	if n.Mode == cdn {
		if s == "3" {
			fmt.Fprintln(c.out, "Safari 关闭 ECH，SNI 可见。")
			n.DNS = ""
			return nil
		}
		if n.DNS == "" {
			n.DNS = defaultDNS
		}
		v, e := c.ask("ECH 解析器，可输入 HTTPS 地址或 off 关闭", n.DNS)
		if e != nil {
			return e
		}
		if v == "off" {
			v = ""
		}
		n.DNS = v
	}
	return nil
}
func (c *console) custom(n *Node) error {
	var e error
	n.Address, e = c.ask("客户端连接地址", n.Address)
	if e != nil {
		return e
	}
	if n.Mode == cdn {
		n.SNI, e = c.ask("SNI 和 Host", n.SNI)
		if e != nil {
			return e
		}
	}
	return c.clientOptions(n)
}
func (c *console) newNode(all []Node) error {
	for i := tcp; i <= direct; i++ {
		fmt.Fprintf(c.out, "%d. %s\n", i, modes[i])
	}
	v, e := c.ask("选择类型（0 返回）", "")
	if e != nil {
		return e
	}
	if v == "0" {
		return canceled
	}
	mode, e := strconv.Atoi(v)
	if e != nil || mode < tcp || mode > direct {
		return errors.New("无效类型")
	}
	n := Node{Mode: mode, Mux: 128, Listen: "::", Fingerprint: "chrome"}
	port, e := c.ask("监听端口（回车随机 10000–60000）", "")
	if e != nil {
		return e
	}
	if port == "" {
		for i := 0; i < 100; i++ {
			x, e := rand.Int(rand.Reader, big.NewInt(50001))
			if e != nil {
				return e
			}
			n.Port = int(x.Int64()) + 10000
			if available(n.Port, all) {
				break
			}
		}
	} else {
		n.Port, _ = strconv.Atoi(port)
	}
	if !available(n.Port, all) {
		return errors.New("端口不可用")
	}
	pq := false
	if mode == cdn {
		n.Listen = "127.0.0.1"
		n.SNI, e = c.ask("已发布域名（可稍后在客户端替换）", "change-me.invalid")
		if e != nil {
			return e
		}
		n.Address = n.SNI
	} else {
		n.Address, e = c.ask("公网 IP 或域名", "change-me.invalid")
		if e != nil {
			return e
		}
	}
	if mode == reality {
		n.SNI, e = c.ask("REALITY SNI", "www.nvidia.com")
		if e != nil {
			return e
		}
		n.Target, e = c.ask("REALITY 目标", n.SNI+":443")
		if e != nil {
			return e
		}
		s, e := c.ask("证书证明  1. 标准  2. ML-DSA-65", "1")
		if e != nil {
			return e
		}
		if s != "1" && s != "2" {
			return errors.New("无效证明类型")
		}
		pq = s == "2"
	}
	if e = c.clientOptions(&n); e != nil {
		return e
	}
	if mode == direct {
		fmt.Fprintln(c.out, "直连使用 HTTP packet-up 和 VLESS ENC，不启用外层 TLS。")
	}
	if e = c.confirm(fmt.Sprintf("创建 %s，监听 %s:%d", modes[mode], n.Listen, n.Port)); e != nil {
		return e
	}
	if e = n.generate(core, pq); e != nil {
		return e
	}
	if e = create(n); e != nil {
		return e
	}
	c.show(n, false)
	return nil
}
func (c *console) migration(all []Node) error {
	list, e := oldNodes()
	if e != nil {
		return e
	}
	if len(list) == 0 {
		return errors.New("未找到旧版节点")
	}
	for i, v := range list {
		fmt.Fprintf(c.out, "%d. %s\n", i+1, v.unit)
	}
	s, e := c.ask("选择要迁移的旧节点", "")
	if e != nil {
		return e
	}
	i, e := strconv.Atoi(s)
	if e != nil || i < 1 || i > len(list) {
		return errors.New("无效编号")
	}
	old := list[i-1]
	n, e := old.read()
	if e != nil {
		return e
	}
	fmt.Fprintln(c.out, "保留原文件，使用 Xray 原生连接限制和超时。旧版专有策略不迁移。")
	if e = c.confirm(fmt.Sprintf("将 %s 端口 %d 切换到 Xray", modes[n.Mode], n.Port)); e != nil {
		return e
	}
	if e = migrate(old, n, all); e != nil {
		return e
	}
	c.show(n, false)
	return nil
}
