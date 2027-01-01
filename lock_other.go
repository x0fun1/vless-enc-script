//go:build !linux

package main

import "errors"

func lock() (func(), error) { return nil, errors.New("需要 Linux") }
