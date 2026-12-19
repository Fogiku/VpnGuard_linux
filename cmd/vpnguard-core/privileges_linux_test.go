package main

import (
	"strings"
	"testing"
)

func TestPrivilegeCheck(t *testing.T) {
	const clean = "Name:\tcore\nUid:\t1000 1000 1000 1000\nGid:\t1000 1000 1000 1000\n" +
		"CapInh:\t0000\nCapPrm:\t0000\nCapEff:\t0000\nCapBnd:\tffff\nCapAmb:\t0000\nGroups:\t1000 1001\nNoNewPrivs:\t1\n"
	if err := checkPrivileges(clean); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivileges(strings.Replace(clean, "Groups:\t1000 1001", "Groups:", 1)); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"Groups:\t1000 1001", "Groups:\t1000 0"}, {"Groups:", "Missing:"},
		{"NoNewPrivs:\t1", "NoNewPrivs:\t0"}, {"NoNewPrivs:", "Missing:"},
		{"Uid:\t1000", "Uid:\t0"}, {"1000 1000 1000 1000", "1000 0 1000 1000"},
		{"1000 1000 1000 1000", "1000 1000 0 1000"}, {"Gid:\t1000", "Gid:\t0"},
		{"1000 1000", "invalid 1000"}, {"1000 1000", "1000"},
		{"CapInh:\t0000", "CapInh:\t0001"}, {"CapPrm:\t0000", "CapPrm:\t1000"},
		{"CapEff:\t0000", "CapEff:\t000a"}, {"CapAmb:\t0000", "CapAmb:\t0004"},
		{"CapEff:\t0000", "CapEff:\tinvalid"}, {"CapPrm:\t0000", ""},
	} {
		if err := checkPrivileges(strings.Replace(clean, change[0], change[1], 1)); err == nil {
			t.Errorf("accepted change %q", change)
		}
	}
}
