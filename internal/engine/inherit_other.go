//go:build !linux

package engine

import "errors"

func (m *Manager) ActivateInherited() {}

func InheritMihomo(string, int) (*Manager, error) {
	return nil, errors.New("Mihomo handoff requires Linux")
}
