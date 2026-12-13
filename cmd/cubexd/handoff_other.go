//go:build !linux

package main

import (
	"errors"
	"net"
)

func validateHandoffUnit(string) error { return errors.New("supervised handoff requires Linux") }
func (s *Server) enableHandoff(unit, addr string, ln net.Listener, child bool) error {
	return validateHandoffUnit(unit)
}
