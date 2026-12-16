//go:build !linux

package main

import "os"

// Non-Linux systems only exercise the deployment code in tests.
func acquire(path string) (func(), error) {
	lock := path + ".lock"
	if err := os.Mkdir(lock, 0700); err != nil {
		return nil, err
	}
	return func() { os.Remove(lock) }, nil
}
func syncDir(string) error { return nil }
