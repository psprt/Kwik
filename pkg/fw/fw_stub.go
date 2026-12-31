//go:build !linux

package fw

// Manager is a no-op stub on non-Linux operating systems.
type Manager struct {
	opts Options
}

// DetectBackend always returns BackendNone outside Linux.
func DetectBackend() Backend { return BackendNone }

// Apply is a no-op on non-Linux operating systems.
func Apply(opts Options) (*Manager, error) {
	return &Manager{opts: opts.normalized()}, nil
}

// Status returns inactive status outside Linux.
func (m *Manager) Status() Status {
	return Status{Active: false, Backend: string(BackendNone), Notes: "auto_firewall requires Linux"}
}

// Close is a no-op outside Linux.
func (m *Manager) Close() error { return nil }
