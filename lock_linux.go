package main

import (
	"errors"
	"os"
	"syscall"
)

func lock() (func(), error) {
	f, e := os.OpenFile("/run/venc.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("已有 venc 操作正在运行")
	}
	return func() { f.Close() }, nil
}
