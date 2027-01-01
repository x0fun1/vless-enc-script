package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var canceled = errors.New("已取消")
var idle = errors.New("输入超时")
var back = errors.New("back")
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
	fmt.Fprintln(c.out, "\n"+action)
	fmt.Fprintln(c.out, "回车   确认\nN / n  取消")
	for {
		v, e := c.ask("请选择", "")
		if e != nil {
			return e
		}
		if v == "" {
			return nil
		}
		fmt.Fprintln(c.out, "确认请直接按回车，取消请输入 N 或 n。")
	}
}

// A blank answer is accepted only for an explicit default.
func (c *console) choose(title string, options []string, def int) (int, error) {
	return c.selectNumber(title, options, def, "返回")
}

func (c *console) selectNumber(title string, options []string, def int, zero string) (int, error) {
	fmt.Fprintln(c.out, "\n"+title)
	for i, option := range options {
		fmt.Fprintf(c.out, "%d. %s\n", i+1, option)
	}
	fmt.Fprintln(c.out, "0. "+zero)
	prompt := "请输入编号"
	defaultValue := ""
	if def > 0 {
		defaultValue = strconv.Itoa(def)
		prompt += "（回车选择" + options[def-1] + "）"
	}
	for {
		s, err := c.ask(prompt, defaultValue)
		if err != nil {
			return 0, err
		}
		if s == "0" {
			return 0, back
		}
		i, err := strconv.Atoi(s)
		if err == nil && i >= 1 && i <= len(options) && strconv.Itoa(i) == s {
			return i, nil
		}
		fmt.Fprintf(c.out, "请输入 0 到 %d 之间的编号。\n", len(options))
	}
}

func (c *console) field(prompt, def string, valid func(string) bool, hint string) (string, error) {
	for {
		value, err := c.ask(prompt, def)
		if err != nil || valid(value) {
			return value, err
		}
		fmt.Fprintln(c.out, hint)
	}
}

func (c *console) loop() error {
	for {
		ver, err := coreVersion(core)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.out, "\nVenc v%s  ·  Xray %s\n回车   使用 [默认值]\nN / n  取消当前操作\n", version, ver)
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

var groups = []string{"节点管理", "服务与日志", "系统维护"}
var operations = [][]string{
	{"创建节点", "查看通用链接", "删除节点", "导出 Xray 出站 JSON", "临时修改客户端参数并导出"},
	{"查看节点状态", "查看最近日志", "启动节点并启用开机启动", "停止节点并关闭开机启动", "重启所有运行中的节点"},
	{"更新 Xray 核心", "设置节点出站 IP 偏好", "更新 Venc 管理工具", "迁移旧版节点", "卸载 Venc 并删除全部托管节点"},
}

func (c *console) action() error {
	group, e := c.selectNumber("主菜单", groups, 0, "退出")
	if errors.Is(e, back) {
		return leave
	}
	if e != nil {
		return e
	}
	i := group - 1
	for {
		choice, e := c.choose(groups[i], operations[i], 0)
		if errors.Is(e, back) {
			return nil
		}
		if e != nil {
			return e
		}
		all, e := loadNodes(nodes)
		if e != nil {
			return e
		}
		e = c.execute(fmt.Sprintf("%d/%d", group, choice), all)
		if !errors.Is(e, back) {
			return e
		}
	}
}

func (c *console) execute(key string, all []Node) error {
	var e error
	switch key {
	case "1/1":
		return c.newNode(all)
	case "2/5":
		live := running(all)
		if len(live) == 0 {
			return errors.New("无运行中的节点")
		}
		if e = c.confirm(fmt.Sprintf("重启 %d 个运行中的节点", len(live))); e != nil {
			return e
		}
		return c.result(startRunning(live), "已重启运行中的节点。")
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
		if len(all) == 0 {
			return errors.New("还没有托管节点")
		}
		prefs := []string{"优先使用 IPv4", "恢复默认设置"}
		v, err := c.choose("出站 IP 偏好（仅影响托管节点）", prefs, 0)
		if err != nil {
			return err
		}
		if e = c.confirm(prefs[v-1] + "，并重启运行中的节点"); e != nil {
			return e
		}
		return c.result(preferIPv4(all, v == 1), "已更新出站 IP 偏好。")
	case "3/3":
		return c.updateManager()
	case "3/4":
		return c.migration(all)
	case "3/5":
		if e = c.confirm(fmt.Sprintf("卸载 Venc 并永久删除 %d 个托管节点、密钥和独立安装的核心", len(all))); e != nil {
			return e
		}
		if e = uninstall(all); e != nil {
			return e
		}
		fmt.Fprintln(c.out, "已卸载 Venc。")
		return leave
	}
	if len(all) == 0 {
		return errors.New("还没有托管节点")
	}
	var options []string
	for _, n := range all {
		state := "已停止"
		if active(n.unit()) {
			state = "运行中"
		}
		options = append(options, fmt.Sprintf("%s  %s  %s  %s", n.UUID[:8], modes[n.Mode], n.listener(), state))
	}
	def := 0
	if key == "1/2" {
		options = append(options, "显示全部链接")
		def = len(options)
	}
	id, e := c.choose("选择节点", options, def)
	if e != nil {
		return e
	}
	if id > len(all) {
		for _, n := range all {
			c.show(n, false)
		}
		return nil
	}
	n := all[id-1]
	switch key {
	case "1/2":
		c.show(n, false)
	case "1/3":
		if e = c.confirm("永久删除节点 " + n.UUID[:8] + "（" + n.listener() + "）"); e != nil {
			return e
		}
		return c.result(deleteNode(n), "节点已删除。")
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
		if active(n.unit()) {
			if enabled(n.unit()) {
				fmt.Fprintln(c.out, "节点已在运行，且已启用开机启动。")
				return nil
			}
			return c.result(system("enable", n.unit()), "节点已在运行，已启用开机启动。")
		}
		return c.result(changeState(n.unit(), true, true), "节点已启动，已启用开机启动。")
	case "2/4":
		if e = c.confirm("停止节点 " + n.UUID[:8] + " 并关闭开机启动"); e != nil {
			return e
		}
		return c.result(changeState(n.unit(), false, false), "节点已停止，已关闭开机启动。")
	default:
		return errors.New("无效操作")
	}
	return nil
}

func (c *console) result(err error, message string) error {
	if err == nil {
		fmt.Fprintln(c.out, message)
	}
	return err
}

func (n Node) listener() string {
	return net.JoinHostPort(n.Listen, strconv.Itoa(n.Port))
}

func (c *console) show(n Node, withJSON bool) {
	n.clientDefaults()
	fmt.Fprintf(c.out, "\n%s  ·  %s\n", modes[n.Mode], n.UUID[:8])
	if n.Mode == cdn {
		fmt.Fprintf(c.out, "Cloudflare Tunnel 回源 http://%s，保留路径 %s\n", n.listener(), n.Path)
		if n.SNI == "" {
			fmt.Fprintln(c.out, "尚未设置发布域名。使用前请在 1 → 5 或客户端填写 CDN 连接地址和发布域名（SNI、Host）。")
		}
	}
	if n.Address == "" {
		fmt.Fprintln(c.out, "未检测到本机 IPv4，请在 1 → 5 手动填写客户端连接地址。")
		return
	}
	link, out := n.export()
	fmt.Fprintln(c.out, "通用链接（含凭据，请勿公开）\n"+link)
	if withJSON {
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(c.out, "Xray 出站 JSON\n"+string(b))
	}
}

func (c *console) clientOptions(n *Node) error {
	if n.Mode != cdn && n.Mode != reality {
		return nil
	}
	browsers := []string{"Chrome", "Firefox", "Safari"}
	def := 1
	for i, name := range browsers {
		if strings.EqualFold(name, n.Fingerprint) {
			def = i + 1
		}
	}
	s, e := c.choose("浏览器指纹", browsers, def)
	if e != nil {
		return e
	}
	n.Fingerprint = strings.ToLower(browsers[s-1])
	if n.Mode == cdn {
		if n.Fingerprint == "safari" {
			fmt.Fprintln(c.out, "Safari 关闭 ECH，SNI 可见。")
			n.DNS = ""
			return nil
		}
		if n.DNS == "" {
			n.DNS = defaultDNS
		}
		v, e := c.field("ECH 解析器（输入 off 关闭）", n.DNS, func(s string) bool {
			return strings.EqualFold(s, "off") || validDNS(s)
		}, "请输入有效的 HTTPS 解析器地址，或输入 off 关闭 ECH。")
		if e != nil {
			return e
		}
		if strings.EqualFold(v, "off") {
			v = ""
		}
		n.DNS = v
	}
	return nil
}

func (c *console) address(mode int, def string) (string, error) {
	prompt := "客户端连接地址（IP 或域名）"
	if mode == cdn {
		prompt = "Cloudflare 发布域名或连接 IP"
	}
	if def == "" {
		fmt.Fprintln(c.out, "未检测到可用的本机 IPv4，请手动填写。")
	} else if ip, err := netip.ParseAddr(def); err == nil && localOnly(ip) {
		fmt.Fprintln(c.out, "默认地址是内网 IP，外网访问请填写可达的公网 IP 或域名。")
	}
	return c.field(prompt, def, func(s string) bool {
		if missingHost(s) {
			return false
		}
		if ip := net.ParseIP(s); ip != nil {
			return !ip.IsUnspecified() && !ip.IsMulticast()
		}
		return validDomain(s)
	}, "请输入 IP 或域名，不要包含协议、端口或路径。")
}

func validDomain(s string) bool {
	return !missingHost(s) && domain(s) && strings.Trim(s, "0123456789.") != ""
}

func (c *console) custom(n *Node) error {
	n.clientDefaults()
	var e error
	n.Address, e = c.address(n.Mode, n.Address)
	if e != nil {
		return e
	}
	if n.Mode == cdn {
		if n.SNI == "" && domain(n.Address) {
			n.SNI = n.Address
		}
		n.SNI, e = c.field("Cloudflare 发布域名（SNI 和 Host）", n.SNI, validDomain, "请填写已发布的域名。")
		if e != nil {
			return e
		}
	}
	return c.clientOptions(n)
}

func (c *console) port(all []Node) (int, error) {
	for {
		s, e := c.ask("监听端口（回车随机选择 10000–60000）", "")
		if e != nil {
			return 0, e
		}
		if s == "" {
			for i := 0; i < 100; i++ {
				x, e := rand.Int(rand.Reader, big.NewInt(50001))
				if e != nil {
					return 0, e
				}
				if p := int(x.Int64()) + 10000; available(p, all) {
					return p, nil
				}
			}
			fmt.Fprintln(c.out, "未找到随机端口，请手动指定。")
			continue
		}
		if p, err := strconv.Atoi(s); err == nil && available(p, all) {
			return p, nil
		}
		fmt.Fprintln(c.out, "端口无效或已占用，请输入 1–65535 内的可用端口。")
	}
}

func (c *console) newNode(all []Node) error {
	mode, e := c.choose("节点类型", modes[1:], 0)
	if e != nil {
		return e
	}
	n := Node{Mode: mode, Mux: 128, Listen: "::", Fingerprint: "chrome"}
	n.Port, e = c.port(all)
	if e != nil {
		return e
	}
	n.Address, e = c.address(mode, serverIPv4())
	if e != nil {
		return e
	}
	pq := false
	if mode == cdn {
		n.Listen = "127.0.0.1"
		if domain(n.Address) {
			n.SNI = n.Address
		} else {
			fmt.Fprintln(c.out, "IP 仅作为连接地址。使用 CDN 前请在客户端补齐发布域名（SNI 和 Host）并确认连接地址指向 CDN。")
		}
	}
	if mode == reality {
		n.SNI, e = c.field("REALITY SNI", "www.nvidia.com", validDomain, "请输入有效的 SNI 域名。")
		if e != nil {
			return e
		}
		n.Target, e = c.field("REALITY 目标", n.SNI+":443", validTarget, "请输入有效的目标地址和端口，例如 example.com:443。")
		if e != nil {
			return e
		}
		s, e := c.choose("证书证明", []string{"标准", "ML-DSA-65"}, 1)
		if e != nil {
			return e
		}
		pq = s == 2
	}
	if e = c.clientOptions(&n); e != nil {
		return e
	}
	if mode == direct {
		fmt.Fprintln(c.out, "直连使用 HTTP packet-up 和 VLESS ENC，不启用外层 TLS。")
	}
	if e = c.confirm(fmt.Sprintf("创建 %s\n客户端连接地址  %s\n服务端监听地址  %s", modes[mode], n.endpoint(), n.listener())); e != nil {
		return e
	}
	if e = n.generate(core, pq); e != nil {
		return e
	}
	if e = create(n); e != nil {
		return e
	}
	fmt.Fprintln(c.out, "节点已创建并启动。")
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
	var options []string
	for _, v := range list {
		options = append(options, v.unit)
	}
	i, e := c.choose("选择要迁移的旧节点", options, 0)
	if e != nil {
		return e
	}
	old := list[i-1]
	n, e := old.read()
	if e != nil {
		return e
	}
	n.clientDefaults()
	if n.Address == "" {
		n.Address, e = c.address(n.Mode, "")
		if e != nil {
			return e
		}
		n.clientDefaults()
	}
	fmt.Fprintln(c.out, "保留原文件，使用 Xray 原生连接限制和超时。旧版专有策略不迁移。")
	if e = c.confirm(fmt.Sprintf("将 %s 端口 %d 切换到 Xray", modes[n.Mode], n.Port)); e != nil {
		return e
	}
	if e = migrate(old, n, all); e != nil {
		return e
	}
	fmt.Fprintln(c.out, "节点已迁移。")
	c.show(n, false)
	return nil
}
