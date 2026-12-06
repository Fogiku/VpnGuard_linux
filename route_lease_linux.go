//go:build linux

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

func lockRouteFiles() (func(), error) {
	return lockGatewayFile("routes.lock")
}
func lockGatewayFile(name string) (func(), error) {
	return lockGatewayFileWithFlags(name, syscall.LOCK_EX)
}
func lockGatewayInstance() (func(), error) {
	return lockGatewayFileWithFlags("agent.lock", syscall.LOCK_EX|syscall.LOCK_NB)
}
func lockGatewayFileWithFlags(name string, flags int) (func(), error) {
	f, err := os.OpenFile(filepath.Join(DataDir, name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), flags); err != nil {
		f.Close()
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}
func syncRouteDirectory() error {
	f, err := os.Open(DataDir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
