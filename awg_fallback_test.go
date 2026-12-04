package main

import (
	"strings"
	"testing"
)

func TestAWGFallback(t *testing.T) {
	for _, tc := range []struct {
		configs                []string
		working, want, actions string
		fail                   bool
	}{
		{[]string{"a"}, "", "", "", false},
		{[]string{"a", "b", "c"}, "c", "c", "stop a,start b,probe b,stop b,start c,probe c", false},
		{[]string{"b", "a"}, "", "", "stop a,start b,probe b,stop b,start a", true},
	} {
		var actions []string
		got, err := tryAWGFallback("a", tc.configs, func(action, name string) bool { actions = append(actions, action+" "+name); return true }, func(name string) bool { actions = append(actions, "probe "+name); return name == tc.working })
		if got != tc.want || (err != nil) != tc.fail || strings.Join(actions, ",") != tc.actions {
			t.Fatalf("got %q %v %v", got, err, actions)
		}
	}
}
