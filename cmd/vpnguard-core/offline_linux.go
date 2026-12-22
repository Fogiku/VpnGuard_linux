//go:build !corepilot

package main

import "context"

const pilotUsage = ""

func parsePilot([]string) func(context.Context) error { return nil }
