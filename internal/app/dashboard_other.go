//go:build !linux

package app

import "time"

// Only the supported Linux platforms use interactive terminal controls.
func (meshRuntime) interactiveDashboard(clusterView, time.Duration) (bool, error) { return false, nil }
