package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const oldBase = "/usr/local/etc/vless-rust"

type oldConfig struct {
	Listen, Decryption, Fingerprint string
	Users                           []string
	Vision                          bool
	Reality                         *struct {
		Private string `json:"private_key"`
		SID     string `json:"short_id"`
		SNI     string `json:"server_name"`
		Target  string
		Spider  string   `json:"spider_x"`
		Seed    string   `json:"mldsa65_seed"`
		Time    int64    `json:"max_time_diff_secs"`
		CA      []string `json:"target_ca_certificates"`
	}
	XHTTP *struct {
		Path  string
		NoECH bool   `json:"no_ech"`
		DNS   string `json:"ech_dns"`
	}
	Limits struct {
		Mux     int  `json:"max_mux_streams"`
		Private bool `json:"allow_private_destinations"`
	}
}
type legacy struct{ dir, unit string }

func oldNodes() ([]legacy, error) {
	var list []legacy
	if exists(oldBase + "/config.json") {
		list = append(list, legacy{oldBase, "vless-rust.service"})
	}
	dirs, e := os.ReadDir(oldBase + "/nodes")
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	for _, d := range dirs {
		if d.IsDir() && nodeName.MatchString(d.Name()) {
			list = append(list, legacy{oldBase + "/nodes/" + d.Name(), "vless-rust@" + d.Name() + ".service"})
		}
	}
	return list, nil
}
func convert(old oldConfig, link string) (Node, error) {
	var n Node
	invalid := errors.New("旧节点与链接不匹配或包含不支持的设置，原服务不变")
	if len(old.Users) != 1 || old.Limits.Private || old.XHTTP != nil && old.Reality != nil {
		return n, invalid
	}
	address, port, e := net.SplitHostPort(old.Listen)
	if e != nil {
		return n, invalid
	}
	p, e := strconv.Atoi(port)
	if e != nil {
		return n, invalid
	}
	u, e := url.Parse(strings.TrimSpace(link))
	if e != nil || u.Scheme != "vless" || u.User == nil || u.User.Username() != old.Users[0] {
		return n, invalid
	}
	q := u.Query()
	n = Node{Mode: tcp, UUID: old.Users[0], Listen: address, Port: p, Address: u.Hostname(), Decryption: old.Decryption, Encryption: q.Get("encryption"), Vision: old.Vision, Fingerprint: old.Fingerprint, Mux: old.Limits.Mux}
	if n.Mux == 0 || n.Mux > 128 {
		n.Mux = 128
	}
	if n.Fingerprint == "" {
		n.Fingerprint = "chrome"
	}
	if r := old.Reality; r != nil {
		if r.SNI != q.Get("sni") || r.SID != q.Get("sid") || len(r.CA) > 0 || q.Get("security") != "reality" {
			return n, invalid
		}
		n.Mode = reality
		n.Private, n.Public, n.ShortID = r.Private, q.Get("pbk"), r.SID
		n.SNI, n.Target, n.Spider = r.SNI, r.Target, r.Spider
		n.Seed, n.Verify, n.TimeDiff = r.Seed, q.Get("pqv"), r.Time
		if n.Spider == "" {
			n.Spider = "/"
		}
	}
	if h := old.XHTTP; h != nil {
		if h.Path != q.Get("path") || q.Get("type") != "xhttp" {
			return n, invalid
		}
		n.Mode = cdn
		n.Path = h.Path
		n.SNI = q.Get("sni")
		if !h.NoECH && n.Fingerprint != "safari" {
			n.DNS = h.DNS
			if n.DNS == "" {
				n.DNS = defaultDNS
			}
		}
	}
	if u.Host != n.endpoint() {
		return n, invalid
	}
	return n, n.validate()
}
func (l legacy) read() (Node, error) {
	var c oldConfig
	if e := readJSON(filepath.Join(l.dir, "config.json"), &c); e != nil {
		return Node{}, e
	}
	file := filepath.Join(l.dir, "link.txt")
	if l.dir == oldBase {
		file = "/root/vless-rust_link.txt"
	}
	b, e := os.ReadFile(file)
	if e != nil {
		return Node{}, e
	}
	return convert(c, string(b))
}
func migrate(l legacy, n Node, all []Node) error {
	if exists(n.dir()) {
		return errors.New("此节点已经导入")
	}
	for _, current := range all {
		if current.Port == n.Port {
			return errors.New("端口已被托管节点占用")
		}
	}
	dir, e := prepare(core, nodes, n)
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	on, boot := active(l.unit), enabled(l.unit)
	if e = os.Rename(dir, n.dir()); e != nil {
		return e
	}
	if e = changeState(l.unit, false, false); e == nil {
		e = changeState(n.unit(), on, boot)
	}
	if e == nil {
		return nil
	}
	fmt.Println("切换失败，正在恢复旧服务。")
	return errors.Join(e, deleteNode(n), changeState(l.unit, on, boot))
}
