package main

import (
	"fmt"
	"strconv"
	"strings"
)

// Check real, effective, saved and filesystem IDs. CapBnd is a ceiling,
// not a grant. Reject even dormant permitted and inheritable capabilities.
func checkPrivileges(status string) error {
	required := map[string]bool{
		"Uid": true, "Gid": true, "CapInh": true, "CapPrm": true,
		"CapEff": true, "CapAmb": true, "NoNewPrivs": true, "Groups": true,
	}
	for line := range strings.SplitSeq(status, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || !required[key] {
			continue
		}
		fields := strings.Fields(value)
		switch key {
		case "NoNewPrivs":
			if strings.TrimSpace(value) != "1" {
				return fmt.Errorf("isolated mode requires NoNewPrivs")
			}
		case "Uid", "Gid", "Groups":
			if key != "Groups" && len(fields) != 4 {
				return fmt.Errorf("invalid %s in process status", key)
			}
			for _, field := range fields {
				id, err := strconv.ParseUint(field, 10, 32)
				if err != nil || id == 0 {
					return fmt.Errorf("isolated mode requires non-root %s", key)
				}
			}
		default:
			if len(fields) != 1 || strings.Trim(fields[0], "0") != "" {
				return fmt.Errorf("isolated mode requires zero %s", key)
			}
		}
		delete(required, key)
	}
	if len(required) > 0 {
		return fmt.Errorf("incomplete credentials in process status")
	}
	return nil
}
