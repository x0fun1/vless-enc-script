package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "错误", e)
		os.Exit(1)
	}
}
func run(args []string) error {
	cmd := "menu"
	if len(args) > 0 {
		cmd = args[0]
		args = args[1:]
	}
	if cmd == "version" || cmd == "--version" {
		fmt.Println("venc", version)
		return nil
	}
	if cmd == "help" || cmd == "--help" || cmd == "-h" {
		fmt.Println("venc [menu|version|check|install|update-core]\ninstall [--xray /path/to/xray] [--no-menu]\nupdate-core [--xray /path/to/xray]")
		return nil
	}
	if cmd != "menu" && cmd != "check" && cmd != "install" && cmd != "update-core" {
		return errors.New("未知命令，请查看 venc help")
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	path := f.String("xray", "", "从本地可执行文件安装官方核心")
	quiet := f.Bool("no-menu", false, "安装完成后退出")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || (*quiet && cmd != "install") || (*path != "" && cmd != "install" && cmd != "update-core") {
		return errors.New("无效参数")
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 && len(os.Args) == 1 && exists(cli) && exists("/usr/bin/sudo") {
		menu := exec.Command("/usr/bin/sudo", "--", cli, "menu")
		menu.Stdin, menu.Stdout, menu.Stderr = os.Stdin, os.Stdout, os.Stderr
		return menu.Run()
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("请在使用 systemd 的 Linux 上以 root 运行")
	}
	if !exists("/run/systemd/system") {
		return errors.New("未检测到正在运行的 systemd")
	}
	unlock, e := lock()
	if e != nil {
		return e
	}
	defer unlock()
	if cmd == "install" {
		for _, d := range []string{base, nodes, "/usr/local", "/usr/local/lib", lib, "/usr/local/bin"} {
			created := !exists(d)
			mode := os.FileMode(0755)
			if strings.HasPrefix(d, base) {
				mode = 0700
			}
			if e = os.MkdirAll(d, mode); e != nil {
				return e
			}
			// An old menu or root shell may have inherited umask 077.
			// DynamicUser must be able to traverse the executable directory.
			if created || d == lib || d == nodes || d == base {
				info, err := os.Lstat(d)
				if err != nil || !info.IsDir() {
					return fmt.Errorf("无效目录 %s", d)
				}
				if e = os.Chmod(d, mode); e != nil {
					return e
				}
			}
		}
		if e = installLocal(*path, true); e != nil {
			return e
		}
		fmt.Printf("已安装 venc %s。输入 venc 打开菜单，旧版节点可在 3 → 4 单独迁移。\n", version)
		if *quiet {
			return nil
		}
	} else if cmd == "update-core" {
		return installLocal(*path, false)
	}
	ver, e := coreVersion(core)
	if e != nil {
		return e
	}
	if cmd == "check" {
		all, e := loadNodes(nodes)
		if e != nil {
			return e
		}
		for _, n := range all {
			if e = checkConfig(core, n.dir()+"/config.json"); e != nil {
				return e
			}
		}
		fmt.Printf("Xray %s，%d 个节点校验通过\n", ver, len(all))
		return nil
	}
	seconds, e := strconv.Atoi(os.Getenv("VENC_INPUT_TIMEOUT_SECONDS"))
	if e != nil || seconds <= 0 || seconds > 86400 {
		seconds = 90
	}
	ui := newConsole(os.Stdin, os.Stdout, time.Duration(seconds)*time.Second)
	return ui.loop()
}
