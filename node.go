package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	tcp = iota + 1
	reality
	cdn
	direct
	defaultDNS = "https://doh.pub/dns-query"
)

var modes = [...]string{"", "VLESS + ENC", "VLESS + ENC + REALITY + Vision", "VLESS + ENC + XHTTP + CDN + ECH", "VLESS + ENC + XHTTP 直连"}

type object = map[string]any
type Node struct {
	Mode                                           int
	Port                                           int
	Address, UUID, Decryption, Encryption          string
	Listen, SNI, Target, Fingerprint, DNS, Path    string
	Private, Public, ShortID, Seed, Verify, Spider string
	Vision, IPv4                                   bool
	Mux                                            int
	TimeDiff                                       int64
}

func (n Node) ID() string  { return "node-" + strings.ReplaceAll(n.UUID, "-", "") }
func (n Node) xhttp() bool { return n.Mode == cdn || n.Mode == direct }
func (n Node) endpoint() string {
	p := n.Port
	if n.Mode == cdn {
		p = 443
	}
	return net.JoinHostPort(n.Address, strconv.Itoa(p))
}
func randomHex(size int) string {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func runCore(core string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, core, args...).Output()
	// Xray errors may quote private keys or portions of the configuration.
	if err != nil {
		return "", fmt.Errorf("Xray %s 执行失败 (%w)", args[0], err)
	}
	return strings.TrimSpace(string(data)), nil
}
func checkConfig(core, config string) error {
	_, err := runCore(core, "run", "-test", "-config", config)
	return err
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var keyRE = regexp.MustCompile(`"(decryption|encryption)"\s*:\s*"([^"]+)"`)

func encPair(out string) (string, string, error) {
	var secret string
	for _, m := range keyRE.FindAllStringSubmatch(out, -1) {
		if m[1] == "decryption" {
			secret = m[2]
			continue
		}
		// vlessenc also prints a separate X25519-only pair. Select ML-KEM-768.
		if validPair(secret, m[2]) {
			return secret, m[2], nil
		}
	}
	return "", "", errors.New("Xray 未输出可用的 ML-KEM-768 ENC 密钥对")
}
func validPair(secret, public string) bool {
	a, b := strings.Split(secret, "."), strings.Split(public, ".")
	if len(a) != 4 || len(b) != 4 || a[0] != "mlkem768x25519plus" || a[0] != b[0] || a[1] != b[1] {
		return false
	}
	sk, e := base64.RawURLEncoding.DecodeString(a[3])
	pk, f := base64.RawURLEncoding.DecodeString(b[3])
	if e != nil || f != nil || len(sk) != 64 || len(pk) != 1184 {
		return false
	}
	// A legacy link may predate a key rotation even if the UUID never changed.
	key, err := mlkem.NewDecapsulationKey768(sk)
	return err == nil && bytes.Equal(pk, key.EncapsulationKey().Bytes())
}

func realityPair(private, public string) bool {
	b, err := base64.RawURLEncoding.DecodeString(private)
	if err != nil {
		return false
	}
	key, err := ecdh.X25519().NewPrivateKey(b)
	return err == nil && base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()) == public
}
func field(out string, keys ...string) string {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		for _, key := range keys {
			if ok && strings.TrimSpace(k) == key {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}
func (n *Node) generate(core string, pq bool) error {
	var err error
	n.UUID, err = runCore(core, "uuid")
	if err != nil {
		return err
	}
	pair, err := runCore(core, "vlessenc")
	if err != nil {
		return err
	}
	n.Decryption, n.Encryption, err = encPair(pair)
	if err != nil {
		return err
	}
	if n.xhttp() {
		n.Path = "/" + randomHex(16)
	}
	if n.Mode == reality {
		out, err := runCore(core, "x25519")
		if err != nil {
			return err
		}
		n.Vision = true
		n.Private = field(out, "PrivateKey")
		n.Public = field(out, "Password (PublicKey)", "Password", "PublicKey")
		n.ShortID = randomHex(8)
		n.Spider = "/"
		n.TimeDiff = 300
		if pq {
			out, err = runCore(core, "mldsa65")
			if err != nil {
				return err
			}
			n.Seed, n.Verify = field(out, "Seed"), field(out, "Verify")
			if n.Seed == "" || n.Verify == "" {
				return errors.New("无法读取 ML-DSA-65 输出")
			}
		}
	}
	return n.validate()
}

var label = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func host(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	if len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}
func domain(s string) bool { return host(s) && net.ParseIP(s) == nil && strings.Contains(s, ".") }
func validDNS(s string) bool {
	u, err := url.Parse(s)
	if err != nil || !strings.HasPrefix(s, "https://") || len(s) > 512 || !host(u.Hostname()) || strings.ContainsAny(s, "@+#?\\ \n\t\r") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		num, e := strconv.Atoi(p)
		return e == nil && num > 0 && num <= 65535
	}
	return true
}
func validTarget(target string) bool {
	h, p, err := net.SplitHostPort(target)
	v, pe := strconv.Atoi(p)
	return err == nil && pe == nil && v > 0 && v <= 65535 && host(h)
}
func (n Node) validate() error {
	if n.Mode < tcp || n.Mode > direct || n.Port < 1 || n.Port > 65535 || !host(n.Address) || net.ParseIP(n.Listen) == nil {
		return errors.New("节点类型、地址或端口无效")
	}
	if !uuidRE.MatchString(n.UUID) || !validPair(n.Decryption, n.Encryption) {
		return errors.New("UUID 或 ENC 密钥无效")
	}
	if n.Mux < 0 || n.Mux > 128 {
		return errors.New("Mux 上限无效")
	}
	if n.xhttp() && (n.Vision || !strings.HasPrefix(n.Path, "/") || len(n.Path) < 2 || strings.ContainsAny(n.Path, "?# \r\n")) {
		return errors.New("XHTTP 路径或流控无效")
	}
	if n.Mode == cdn || n.Mode == reality {
		pendingDomain := n.Mode == cdn && n.SNI == "" && net.ParseIP(n.Address) != nil
		if (!domain(n.SNI) && !pendingDomain) || (n.Fingerprint != "chrome" && n.Fingerprint != "firefox" && n.Fingerprint != "safari") {
			return errors.New("域名或指纹无效")
		}
	}
	if n.Mode == cdn && !net.ParseIP(n.Listen).IsLoopback() {
		return errors.New("CDN 回源必须监听本机")
	}
	if n.DNS != "" && (n.Mode != cdn || n.Fingerprint == "safari" || !validDNS(n.DNS)) {
		return errors.New("ECH 仅支持 CDN 的 Chrome / Firefox 和合法 HTTPS 解析器")
	}
	if n.Mode == reality {
		if !validTarget(n.Target) || !realityPair(n.Private, n.Public) || n.ShortID == "" || (n.Seed == "") != (n.Verify == "") {
			return errors.New("REALITY 目标或密钥无效")
		}
	}
	return nil
}

func (n Node) server() object {
	user := object{"id": n.UUID}
	if n.Vision {
		user["flow"] = "xtls-rprx-vision"
	}
	stream := object{"network": "tcp", "security": "none"}
	if n.xhttp() {
		stream = object{"network": "xhttp", "security": "none", "xhttpSettings": object{"path": n.Path, "mode": "packet-up"}}
	}
	if n.Mode == reality {
		r := object{"target": n.Target, "serverNames": []string{n.SNI}, "shortIds": []string{n.ShortID}, "privateKey": n.Private, "maxTimeDiff": n.TimeDiff * 1000}
		if n.Seed != "" {
			r["mldsa65Seed"] = n.Seed
		}
		stream["security"] = "reality"
		stream["realitySettings"] = r
	}
	opts := object{}
	freedom := object{"protocol": "freedom", "tag": "direct", "settings": opts}
	if n.IPv4 {
		opts["domainStrategy"] = "UseIPv4v6"
	}
	// Keep the previous default of denying private destinations, without a geoip.dat dependency.
	private := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
	opts["firewall"] = []object{{"action": "block", "ip": private}}
	return object{"log": object{"loglevel": "warning"}, "inbounds": []object{{"listen": n.Listen, "port": n.Port, "protocol": "vless", "settings": object{"clients": []object{user}, "decryption": n.Decryption}, "streamSettings": stream}},
		"outbounds": []object{freedom},
	}
}

func (n Node) export() (string, object) {
	q := url.Values{"encryption": {n.Encryption}, "type": {"tcp"}, "security": {"none"}}
	settings := object{"address": n.Address, "port": n.Port, "id": n.UUID, "encryption": n.Encryption}
	stream := object{"network": "tcp", "security": "none"}
	out := object{"protocol": "vless", "settings": settings, "streamSettings": stream}
	if n.xhttp() {
		extra := object{"xmux": object{"maxConnections": 1, "hKeepAlivePeriod": 15, "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"}}
		data, _ := json.Marshal(extra)
		q.Set("type", "xhttp")
		q.Set("path", n.Path)
		q.Set("mode", "packet-up")
		q.Set("extra", string(data))
		x := object{"path": n.Path, "mode": "packet-up", "extra": extra}
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = x
		if n.Mode == cdn {
			settings["port"] = 443
			q.Set("security", "tls")
			q.Set("fp", n.Fingerprint)
			q.Set("alpn", "h2")
			tls := object{"fingerprint": n.Fingerprint, "alpn": []string{"h2"}}
			if n.SNI != "" {
				q.Set("sni", n.SNI)
				q.Set("host", n.SNI)
				x["host"] = n.SNI
				tls["serverName"] = n.SNI
			}
			if n.DNS != "" {
				tls["echConfigList"] = n.DNS
				q.Set("ech", n.DNS)
			}
			stream["security"] = "tls"
			stream["tlsSettings"] = tls
		}
	} else {
		if n.Mux > 0 {
			settings["multiplex"] = object{"maxInnerConns": n.Mux}
		}
		if n.Mux == 128 {
			out["mux"] = object{"enabled": true, "concurrency": 128}
		}
		if n.Vision {
			settings["flow"] = "xtls-rprx-vision"
			q.Set("flow", "xtls-rprx-vision")
		}
		if n.Mode == reality {
			r := object{"serverName": n.SNI, "fingerprint": n.Fingerprint, "password": n.Public, "shortId": n.ShortID, "spiderX": n.Spider}
			q.Set("security", "reality")
			q.Set("sni", n.SNI)
			q.Set("fp", n.Fingerprint)
			q.Set("pbk", n.Public)
			q.Set("sid", n.ShortID)
			q.Set("spx", n.Spider)
			if n.Verify != "" {
				r["mldsa65Verify"] = n.Verify
				q.Set("pqv", n.Verify)
			}
			stream["security"] = "reality"
			stream["realitySettings"] = r
		}
	}
	return "vless://" + n.UUID + "@" + n.endpoint() + "?" + q.Encode() + "#VLESS-" + n.UUID[:8], out
}
