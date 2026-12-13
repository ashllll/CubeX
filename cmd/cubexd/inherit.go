package main

import (
	"fmt"
	"net"
	"os"
)

func inheritedListener(file *os.File, addr string) (net.Listener, error) {
	if file == nil {
		return nil, fmt.Errorf("missing panel socket")
	}
	defer file.Close()
	want, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return nil, err
	}
	ln, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	got, ok := ln.Addr().(*net.TCPAddr)
	if !ok || got.Port != want.Port || got.Zone != want.Zone ||
		(!got.IP.Equal(want.IP) && !(got.IP.IsUnspecified() && want.IP.IsUnspecified())) {
		ln.Close()
		return nil, fmt.Errorf("inherited listener %s does not match %s", ln.Addr(), addr)
	}
	return ln, nil
}
