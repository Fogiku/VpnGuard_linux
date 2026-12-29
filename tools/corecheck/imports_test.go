// Package corecheck checks the proposed Core boundaries without linking the gateway.
package corecheck

import (
	"fmt"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

const module = "vpnguard"

// Paths below describe roles. A role may depend on its own subpackages.
// Keep the table in sync with docs/core-v2/DESIGN.md.
var edges = map[string][]string{
	"internal/core/profile":          {"internal/core/config", "internal/core/state"},
	"internal/core/workflow":         {"internal/core/config", "internal/core/profile", "internal/core/state", "internal/core/store", "internal/core/operation", "internal/core/recovery"},
	"internal/core/pilot":            {"internal/core/multirecovery", "contracts", "internal/core/workflow", "internal/core/kernel", "internal/core/config", "internal/core/state", "internal/core/profile", "internal/core/reconcile", "internal/core/operation", "internal/core/recovery", "internal/core/store"},
	"internal/core/simulator":        {"internal/core/pilot", "internal/core/config", "internal/core/recovery", "internal/core/operation"},
	"internal/core/authn":            {"contracts", "internal/core/pilot", "internal/core/store"},
	"internal/core/disklimit":        {"internal/core/multirecovery", "internal/core/operation"},
	"internal/core/remoteaudit":      {"internal/core/store", "internal/core/operation"},
	"internal/core/runtimehost":      {"internal/core/modulehost", "internal/core/lifecycle", "contracts", "internal/core/config", "internal/core/kernel", "internal/core/pilot", "internal/core/simulator", "internal/core/state", "internal/core/store", "internal/core/workflow", "internal/core/profile", "internal/core/operation"},
	"internal/core/update":           {"internal/core/store"},
	"internal/core/updatesupervisor": {"internal/core/update"},
	"cmd/vpnguard-updater":           {"internal/core/update", "internal/core/updatesupervisor"},
	"internal/core/integration":      {"internal/core/netrecovery", "internal/executor/broker", "internal/core/management", "internal/core/routebridge", "internal/core/runtimehost", "internal/core/update", "internal/core/updatesupervisor", "internal/core/disklimit", "internal/core/remoteaudit", "internal/executor/linux", "internal/core/routing", "internal/netapi", "internal/core/modulehost", "internal/core/lifecycle", "internal/core/moduleloader", "internal/core/authn", "contracts", "internal/core/multirecovery", "internal/core/pilot", "internal/core/simulator", "internal/core/workflow", "internal/core/config", "internal/core/profile", "internal/core/state", "internal/core/reconcile", "internal/core/operation", "internal/core/kernel", "internal/core/store", "internal/core/recovery"},
	"internal/core/lifecycle":        {"contracts"},
	"internal/core/multirecovery":    {"internal/core/recovery", "internal/core/operation"},
	"internal/core/moduleloader":     {"contracts"},
	"internal/core/moduleipc":        {"contracts", "internal/core/moduleloader"},
	"internal/core/moduletest":       {"contracts", "sdk", "internal/core/lifecycle", "internal/core/moduleipc", "internal/core/moduleloader", "internal/core/modulehost"},
	"internal/core/modulehost":       {"internal/core/store", "contracts", "internal/core/lifecycle", "internal/core/moduleipc", "internal/core/moduleloader"},
	"contracts":                      {},
	"sdk":                            {"contracts"},
	"modules":                        {"contracts", "sdk"},
	"adapters":                       {"contracts", "sdk"},
	"internal/core/kernel":           {"contracts"},
	"internal/core/routing":          {"contracts"},
	"internal/core/state":            {"contracts"},
	"internal/core/config":           {"contracts"},
	"internal/core/operation":        {},
	"internal/core/recovery":         {"internal/core/operation", "internal/core/kernel"},
	"internal/core/reconcile":        {"internal/core/state"},
	"internal/core/store":            {"contracts", "internal/core/kernel", "internal/core/operation"},
	"internal/core/management":       {"contracts", "internal/core/kernel", "internal/core/pilot", "internal/core/config", "internal/core/state", "internal/core/operation"},
	"internal/core/netrecovery":      {"internal/netapi", "internal/core/operation", "internal/core/recovery"},
	"cmd/vpnguard-flowfeed":          {"adapters", "contracts"},
	"cmd/vpnguard-routepilot":        {"adapters", "contracts", "internal/core/routing", "internal/core/routebridge"},
	"internal/core/routebridge":      {"contracts", "internal/core/routing", "internal/executor/linux", "internal/netapi"},
	"internal/gateway":               {"contracts", "internal/linkstate"},
	"internal/linkstate":             {},
	"internal/controller":            {"contracts", "internal/linkstate"},
	"cmd/vpnguard-controller":        {"internal/controller"},
	"cmd/vpnguard-gateway":           {"internal/gateway"},
	"internal/netapi":                {"contracts"},
	"internal/executor/broker":       {"internal/netapi", "contracts"},
	"internal/executor/linux":        {"internal/netapi", "contracts"},
	"cmd/vpnguard-core":              {"internal/core/runtimehost", "contracts", "internal/core/kernel", "internal/core/routing", "internal/core/store", "internal/core/management", "internal/netapi"},
	"cmd/vpnguard-net":               {"internal/netapi", "internal/executor/broker", "internal/executor/linux"},
}

func role(dir string) string {
	for prefix := range edges {
		if dir == prefix || strings.HasPrefix(dir, prefix+"/") {
			return prefix
		}
	}
	if dir == "internal/core" || strings.HasPrefix(dir, "internal/core/") ||
		dir == "internal/executor" || strings.HasPrefix(dir, "internal/executor/") {
		return "unassigned"
	}
	return "legacy"
}

func allowed(dir, target string) bool {
	from := role(dir)
	if target != module && !strings.HasPrefix(target, module+"/") {
		if from == "legacy" {
			return true
		}
		// Only the isolated metadata store may import the SQLite driver.
		if dir == "internal/core/store" && target == "github.com/ncruces/go-sqlite3/driver" {
			return true
		}
		if target == "C" || target == "unsafe" {
			return false
		}
		if (dir == "internal/linkstate" || dir == "internal/core/moduleloader" || dir == "internal/core/moduleipc" || dir == "internal/core/authn" || dir == "internal/core/disklimit" || dir == "internal/core/updatesupervisor") && target == "golang.org/x/sys/unix" {
			return true
		}
		if (from == "internal/core/updatesupervisor" || from == "cmd/vpnguard-updater") &&
			(target == "net" || strings.HasPrefix(target, "net/") || target == "plugin" || target == "os/exec" && from != "internal/core/updatesupervisor") {
			return false
		}
		if from == "internal/core/authn" && (target == "os/exec" || target == "plugin" || strings.HasPrefix(target, "net/")) {
			return false
		}
		if from == "internal/core/moduleloader" || from == "internal/core/moduleipc" || from == "internal/core/modulehost" {
			if target == "net" || strings.HasPrefix(target, "net/") || target == "plugin" || (target == "os/exec" && from != "internal/core/moduleipc") {
				return false
			}
		}
		if from == "internal/linkstate" && (target == "net" || strings.HasPrefix(target, "net/")) {
			return false
		}
		if (from == "internal/gateway" || from == "cmd/vpnguard-gateway" || from == "internal/controller" || from == "cmd/vpnguard-controller" || from == "internal/linkstate") && (target == "os/exec" || target == "plugin" || target == "syscall" || target == "database/sql") {
			return false
		}
		if from == "internal/gateway" && dir != "internal/gateway/spool" && target == "os" {
			return false
		}
		pure := from == "internal/core/netrecovery" || from == "internal/core/management" || from == "internal/core/multirecovery" || from == "internal/core/lifecycle" || from == "internal/core/pilot" || from == "internal/core/workflow" || from == "internal/core/profile" || from == "internal/core/recovery" || from == "internal/core/operation" || from == "internal/core/state" || from == "internal/core/config" || from == "internal/core/reconcile"
		if from == "cmd/vpnguard-routepilot" && target == "net/netip" {
			return true
		}
		if from == "cmd/vpnguard-routepilot" || from == "internal/core/update" || from == "internal/core/runtimehost" || from == "internal/core/simulator" || from == "cmd/vpnguard-core" || from == "internal/core/kernel" || pure {
			// The stage 02 runtime has no process launcher, listeners or plugins.
			if target == "os/exec" || target == "plugin" || target == "net" || strings.HasPrefix(target, "net/") {
				return false
			}
		}
		if from == "contracts" || from == "internal/core/routing" || from == "internal/core/routebridge" || pure {
			switch target {
			case "os", "os/exec", "syscall", "net", "net/http", "plugin":
				return false
			}
		}
		pkg, err := build.Default.Import(target, "", build.FindOnly)
		return err == nil && pkg.Goroot
	}
	// The test-only lab consumes the same bounded sensor frames as
	// routepilot. It cannot import any other adapter.
	if from == "internal/core/integration" && target == module+"/adapters/linuxflow" {
		return true
	}
	dst := strings.TrimPrefix(target, module+"/")
	to := role(dst)
	if from == to {
		if from == "modules" || from == "adapters" {
			return strings.Split(dir+"/", "/")[1] == strings.Split(dst+"/", "/")[1]
		}
		return true
	}
	return slices.Contains(edges[from], to)
}

// Inspect imports regardless of GOOS, build tags, aliases or test suffix.
func check(tree fs.FS) ([]string, error) {
	var violations []string
	err := fs.WalkDir(tree, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor" || d.Name() == "testdata" || d.Name() == "node_modules") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		dir := path.Dir(name)
		if (role(dir) == "internal/core/integration" || role(dir) == "internal/core/moduletest") && !strings.HasSuffix(name, "_test.go") {
			violations = append(violations, name+": integration is test-only")
		}
		if role(dir) == "unassigned" {
			violations = append(violations, name+": unassigned package")
			return nil
		}
		src, err := fs.ReadFile(tree, name)
		if err != nil {
			return err
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, src, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range file.Imports {
			target, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			// Only the sealed Linux descriptor adapter can construct a launch
			// command. Keep executable path selection out of the registry.
			// Its private fixture also builds the independent probe.
			if target == "os/exec" && (name == "internal/core/moduleloader/installed_linux.go" ||
				name == "internal/core/moduleloader/store_linux_test.go") {
				continue
			}
			// Single syscall adapter for the fixed-width Landlock ruleset.
			if target == "unsafe" && name == "internal/core/moduleipc/landlock_linux.go" {
				continue
			}
			if !allowed(dir, target) {
				violations = append(violations, fmt.Sprintf("%s: forbidden import %q", set.Position(imp.Pos()), target))
			}
		}
		return nil
	})
	return violations, err
}

func TestRepositoryBoundaries(t *testing.T) {
	tree := os.DirFS("../..")
	mod, err := fs.ReadFile(tree, "go.mod")
	if err != nil || !strings.HasPrefix(string(mod), "module "+module+"\n") {
		t.Fatal("check module root and name", err)
	}
	problems, err := check(tree)
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range problems {
		t.Error(msg)
	}
}

func TestBoundaryFixtures(t *testing.T) {
	cases := []struct {
		dir, dep string
		ok       bool
	}{
		{"internal/core/multirecovery", "os", false},
		{"cmd/vpnguard-core", "vpnguard/internal/core/updatesupervisor", false},
		{"cmd/vpnguard-updater", "vpnguard/internal/core/updatesupervisor", true},
		{"internal/gateway", "vpnguard/internal/core/management", false},
		{"internal/gateway", "vpnguard/internal/executor/linux", false},
		{"internal/gateway", "os/exec", false},
		{"internal/gateway", "os", false},
		{"internal/gateway", "golang.org/x/sys/unix", false},
		{"internal/gateway/spool", "os", true},
		{"internal/gateway/spool", "golang.org/x/sys/unix", false},
		{"internal/linkstate", "golang.org/x/sys/unix", true},
		{"internal/linkstate", "net", false},
		{"internal/controller", "os/exec", false},
		{"internal/controller", "vpnguard/internal/gateway", false},
		{"internal/controller", "vpnguard/internal/core/management", false},
		{"internal/gateway", "vpnguard/internal/controller", false},
		{"internal/gateway/spool", "database/sql", false},
		{"internal/gateway/spool", "vpnguard/internal/core/store", false},
		{"internal/core/management", "net", false},
		{"internal/core/routebridge", "net", false},
		{"internal/core/integration", "vpnguard/adapters/linuxflow", true},
		{"internal/core/integration", "vpnguard/adapters/ndpi42", false},
		{"internal/core/routebridge", "vpnguard/adapters/linuxflow", false},
		{"cmd/vpnguard-routepilot", "os/exec", false},
		{"cmd/vpnguard-routepilot", "net", false},
		{"cmd/vpnguard-routepilot", "net/netip", true},
		{"cmd/vpnguard-routepilot", "vpnguard/internal/executor/linux", false},
		{"internal/core/runtimehost", "vpnguard/internal/core/modulehost", true},
		{"internal/core/routebridge", "os/exec", false},
		{"cmd/vpnguard-updater", "os/exec", false},
		{"internal/core/update", "os/exec", false},
		{"internal/core/update", "vpnguard/internal/core/updatesupervisor", false},
		{"internal/core/updatesupervisor", "os/exec", true},
		{"internal/core/updatesupervisor", "net/http", false},
		{"internal/core/updatesupervisor", "vpnguard/internal/core/pilot", false},
		{"internal/core/moduleipc", "net/http", false},
		{"internal/core/moduleipc", "unsafe", false},
		{"internal/core/modulehost", "unsafe", false},
		{"internal/core/moduleipc", "os/exec", true},
		{"internal/core/moduleloader", "os/exec", false},
		{"internal/core/moduleloader", "golang.org/x/sys/unix", true},
		{"internal/core/moduleipc", "golang.org/x/sys/unix", true},
		{"internal/core/modulehost", "os/exec", false},
		{"internal/core/modulehost", "net", false},
		{"internal/core/modulehost", "vpnguard/internal/core/store", true},
		{"internal/core/authn", "os/exec", false},
		{"internal/core/authn", "net/http", false},
		{"internal/core/authn", "net", true},
		{"internal/core/authn", "vpnguard/internal/core/pilot", true},
		{"modules/probe", "vpnguard/internal/core/authn", false},
		{"internal/core/routing", "vpnguard/contracts/policy", true},
		{"internal/core/routing", "net/netip", true},
		{"internal/core/routing", "vpnguard/internal/provider/meduza", false},
		{"internal/core/routing", "vpnguard/modules/intelligence", false},
		{"internal/core/routing", "vpnguard/internal/flowml", false},
		{"internal/core/routing", "vpnguard/internal/executor/linux", false},
		{"internal/core/routing", "os/exec", false},
		{"internal/core/routing", "vpnguard/contractsExtra", false},
		{"internal/core/operation", "vpnguard/internal/core/store", false},
		{"internal/core/operation", "os", false},
		{"internal/core/profile", "vpnguard/internal/core/config", true},
		{"internal/core/profile", "vpnguard/internal/core/state", true},
		{"internal/core/profile", "vpnguard/internal/core/store", false},
		{"internal/core/profile", "os", false},
		{"internal/core/workflow", "vpnguard/internal/core/store", true},
		{"internal/core/workflow", "net", false},
		{"internal/core/pilot", "vpnguard/internal/core/simulator", false},
		{"internal/core/pilot", "os", false},
		{"internal/core/kernel", "vpnguard/internal/core/pilot", false},
		{"internal/core/simulator", "vpnguard/internal/core/store", false},
		{"internal/core/simulator", "net", false},
		{"cmd/vpnguard-core", "vpnguard/internal/core/pilot", false},
		{"cmd/vpnguard", "vpnguard/internal/core/simulator", false},
		{"internal/core/store", "vpnguard/internal/core/workflow", false},
		{"internal/core/kernel", "vpnguard/internal/core/workflow", false},
		{"cmd/vpnguard", "vpnguard/internal/core/workflow", false},
		{"internal/core/config", "vpnguard/internal/core/profile", false},
		{"internal/core/state", "vpnguard/internal/core/profile", false},
		{"internal/core/recovery", "vpnguard/internal/core/kernel/services", true},
		{"internal/core/recovery", "vpnguard/internal/core/store", false},
		{"internal/core/recovery", "vpnguard/internal/executor/linux", false},
		{"internal/core/recovery", "os", false},
		{"internal/core/store", "vpnguard/internal/core/operation", true},
		{"internal/core/store", "github.com/ncruces/go-sqlite3/driver", true},
		{"internal/core/kernel", "github.com/ncruces/go-sqlite3/driver", false},
		{"internal/core/reconcile", "vpnguard/internal/core/state", true},
		{"internal/core/state", "vpnguard/internal/core/reconcile", false},
		{"internal/core/reconcile", "vpnguard/internal/executor/linux", false},
		{"internal/core/reconcile", "vpnguard/internal/core/config", false},
		{"internal/core/reconcile", "os", false},
		{"internal/core/reconcile", "net/http", false},
		{"internal/core/config", "vpnguard/contracts", true},
		{"internal/core/config", "vpnguard/internal/core/state", false},
		{"internal/core/config", "vpnguard/internal/core/store", false},
		{"internal/core/config", "vpnguard", false},
		{"internal/core/config", "os", false},
		{"internal/core/config", "syscall", false},
		{"internal/core/config", "net/http", false},
		{"cmd/vpnguard-core", "vpnguard/internal/core/config", false},
		{"internal/core/state", "vpnguard/contracts", true},
		{"internal/core/state", "vpnguard/internal/core/kernel", false},
		{"internal/core/state", "vpnguard/internal/core/store", false},
		{"internal/core/state", "vpnguard/internal/executor/linux", false},
		{"internal/core/state", "net/http", false},
		{"internal/core/state", "os", false},
		{"internal/core/kernel", "vpnguard/internal/core/state", false},
		{"internal/core/multirecovery", "vpnguard/internal/core/disklimit", false},
		{"internal/core/store", "vpnguard/internal/core/remoteaudit", false},
		{"internal/executor/linux", "vpnguard/internal/core/routing", false},
		{"internal/core/disklimit", "golang.org/x/sys/unix", true},
		{"internal/core/kernel", "vpnguard", false},
		{"internal/core/kernel", "vpnguard/adapters/legacy", false},
		{"internal/core/unknown", "fmt", false},
		{"cmd/vpnguard-core", "vpnguard/internal/core/store", true},
		{"cmd/vpnguard-core", "vpnguard/internal/core/runtimehost", true},
		{"internal/core/runtimehost", "vpnguard/internal/executor/linux", false},
		{"internal/core/runtimehost", "os/exec", false},
		{"internal/core/runtimehost", "net", false},
		{"internal/core/update", "net/http", false},
		{"internal/core/update", "os/exec", false},
		{"cmd/vpnguard-core", "vpnguard", false},
		{"cmd/vpnguard-core", "vpnguard/internal/provider/meduza", false},
		{"cmd/vpnguard-core", "vpnguard/modules/zapret", false},
		{"cmd/vpnguard-core", "net/http", false},
		{"cmd/vpnguard-core", "os/exec", false},
		{"internal/core/kernel", "net", false},
		{"internal/core/kernel", "os/exec", false},
		{"internal/core/kernel", "plugin", false},
		{"internal/legacy", "vpnguard/cmd/vpnguard-core", false},
		{"cmd/vpnguard-core", "vpnguard/internal/executor/broker", false},
		{"internal/executor/broker", "vpnguard/internal/netapi", true},
		{"contracts", "vpnguard/internal/core/kernel", false},
		{"sdk", "vpnguard/internal/netapi", false},
		{"sdk/v1", "vpnguard/contracts/rpc", true},
		{"sdk/v1", "vpnguard/internal/core/lifecycle", false},
		{"modules/probe", "vpnguard/sdk/v1", true},
		{"modules/probe", "vpnguard/internal/core/lifecycle", false},
		{"contracts/rpc", "vpnguard/sdk/v1", false},
		{"internal/core/lifecycle", "vpnguard/contracts/manifest", true},
		{"internal/core/lifecycle", "vpnguard/contracts/rpc", true},
		{"internal/core/lifecycle", "vpnguard/internal/core/pilot", false},
		{"internal/core/lifecycle", "vpnguard/modules/probe", false},
		{"internal/core/lifecycle", "vpnguard/sdk/v1", false},
		{"internal/core/lifecycle", "os/exec", false},
		{"internal/core/lifecycle", "net/http", false},
		{"internal/core/pilot", "vpnguard/internal/core/lifecycle", false},
		{"internal/core/moduletest", "vpnguard/sdk/v1", true},
		{"internal/core/moduletest", "vpnguard/internal/core/store", false},
		{"modules/test", "vpnguard/sdk", true},
		{"modules/test", "vpnguard/modules/test/sub", true},
		{"modules/test", "vpnguard/modules/other", false},
		{"adapters/old", "vpnguard/internal/core/kernel", false},
		{".", "vpnguard/internal/core/routing", false},
	}
	for _, c := range cases {
		src := fmt.Sprintf("//go:build other\n\npackage fixture\nimport _ %q\n", c.dep)
		got, err := check(fstest.MapFS{path.Join(c.dir, "hidden_test.go"): {Data: []byte(src)}})
		if err != nil || (len(got) == 0) != c.ok {
			t.Errorf("%s -> %s: %v %v", c.dir, c.dep, got, err)
		}
	}
}

func TestIntegrationOnlyContainsTests(t *testing.T) {
	for _, dir := range []string{"integration", "moduletest"} {
		problems, err := check(fstest.MapFS{"internal/core/" + dir + "/main.go": {Data: []byte("package " + dir)}})
		if err != nil || len(problems) != 1 || !strings.Contains(problems[0], "test-only") {
			t.Fatal(problems, err)
		}
	}
}
