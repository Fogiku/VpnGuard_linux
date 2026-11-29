//go:build !linux

package main

func resourceDisk(string) *byteUsage { return nil }
