//go:build !linux

package engine

import "errors"

func (m *Manager) ActivateInherited() {}

func InheritCore(string, int) (*Manager, error) {
	return nil, errors.New("core handoff requires Linux")
}

func InheritMihomo(string, int) (*Manager, error) {
	return InheritCore("", 0)
}
