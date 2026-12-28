package runtimehost

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
)

const catalogSchema = "vpnguard.core-module-catalog.v1"

// ModuleRequest is a trusted, offline operator command. Trust pins are
// supplied independently on every invocation, never read from a package.
type ModuleRequest struct {
	Action, TrustDir, AnchorDir, Domain string
	Authority                           ed25519.PublicKey
	Base                                uint64
	Profile, ID                         string
	Requires                            []string
	Observe                             bool
}

type ModuleEntry struct {
	Profile, ID, Version string
	Requires             []string
	Observe, Enabled     bool
	Generation           uint64
}

type ModuleInventory struct {
	Schema   string
	Revision uint64
	Entries  []ModuleEntry
}

type member struct {
	ModuleEntry
	Name, Installation string
	Key, Manifest      [32]byte
}

type moduleCatalog struct {
	Schema   string
	Revision uint64
	Binding  [32]byte
	Members  []member
	Retired  []retiredCursor `json:",omitempty"`
}

var objectName = regexp.MustCompile(`^slot-[A-Z2-7]{26,64}$`)

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func catalogBytes(c moduleCatalog) ([]byte, error) {
	b, err := json.Marshal(c)
	if err != nil || len(b) > 512<<10 {
		return nil, operation.ErrInvalid
	}
	h := sha256.Sum256(b)
	return append(h[:], b...), nil
}

// Only the index rename publishes a new generation. A directory fsync
// failure after rename must leave both generations available for recovery.
func publishCatalog(dir *os.File, c moduleCatalog) error {
	b, err := catalogBytes(c)
	if err != nil {
		return err
	}
	path := filepath.Join(dir.Name(), "pending")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close(), dir.Sync()); err != nil {
		return err
	}
	if err = os.Rename(path, filepath.Join(dir.Name(), "current")); err != nil {
		return err
	}
	return dir.Sync()
}

func readCatalog(dir *os.File, binding [32]byte) (moduleCatalog, error) {
	path := filepath.Join(dir.Name(), "current")
	var c moduleCatalog
	if err := private(path, false); err != nil {
		return c, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return c, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (512<<10)+sha256.Size+1))
	if err != nil || len(b) <= sha256.Size || json.Unmarshal(b[sha256.Size:], &c) != nil ||
		c.Schema != catalogSchema || c.Binding != binding || c.Revision == 0 || c.Revision > 1<<53-1 || len(c.Members) > modulehost.MaxRegistrations {
		return c, operation.ErrInvalid
	}
	expected, err := catalogBytes(c)
	if err != nil || !bytes.Equal(b, expected) {
		return c, operation.ErrInvalid
	}
	seen := make(map[string]bool)
	for _, m := range c.Members {
		if !rpc.ValidID(m.Installation) || !objectName.MatchString(m.Name) || seen[m.Name] || m.Generation == 0 || m.Generation > c.Revision || !rpc.ValidID(m.Profile) || !rpc.ValidID(m.ID) {
			return c, operation.ErrInvalid
		}
		seen[m.Name] = true
	}
	if !c.validRetired() {
		return c, operation.ErrInvalid
	}
	return c, nil
}

// Reclaim only installer-owned names under the private catalog. This runs
// with the exclusive lease, after syncing the last readable commit.
func (c moduleCatalog) reclaim(dir *os.File) error {
	if err := dir.Sync(); err != nil {
		return err
	}
	live := make(map[string]bool)
	for _, m := range c.Members {
		live[m.Name] = true
	}
	entries, err := os.ReadDir(dir.Name())
	if err != nil {
		return err
	}
	for _, e := range entries {
		path := filepath.Join(dir.Name(), e.Name())
		switch {
		case e.Name() == "pending":
			err = os.Remove(path)
		case !live[e.Name()] && objectName.MatchString(e.Name()) && e.IsDir():
			err = os.RemoveAll(path)
		}
		if err != nil {
			return err
		}
	}
	return dir.Sync()
}

func (m member) slot(dir string) ModuleSlot {
	return ModuleSlot{installation: m.Installation, Profile: m.Profile, ID: m.ID, Requires: m.Requires, Observe: m.Observe,
		Directory:  filepath.Join(dir, m.Name, "image"),
		Credential: modulehost.Credential{Dir: filepath.Join(dir, m.Name, "credential"), SHA256: m.Key}}
}

// Manifest versions are exactly three decimal components. Compare them
// without machine-sized integer conversions or differences in zero padding.
func newerRelease(next, current string) bool {
	a, b := strings.Split(next, "."), strings.Split(current, ".")
	if len(a) != 3 || len(b) != 3 {
		return false
	}
	for i := range a {
		x, y := strings.TrimLeft(a[i], "0"), strings.TrimLeft(b[i], "0")
		if len(x) != len(y) {
			return len(x) > len(y)
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func (c *moduleCatalog) change(dir string, sup *modulehost.TrustSupervisor, q ModuleRequest, pkg []byte) error {
	if q.Base != c.Revision || c.Revision >= 1<<53-1 {
		return operation.ErrConflict
	}
	i := slices.IndexFunc(c.Members, func(m member) bool { return m.ID == q.ID && m.Profile == q.Profile })
	var previous string
	var m member
	if q.Action == "install" {
		if i >= 0 || len(c.Members) >= modulehost.MaxRegistrations {
			return operation.ErrConflict
		}
		m.Installation = rand.Text()
		m.ModuleEntry = ModuleEntry{Profile: q.Profile, ID: q.ID, Requires: q.Requires, Observe: q.Observe, Enabled: true}
	} else {
		if i < 0 {
			return operation.ErrConflict
		}
		m = c.Members[i]
		previous = m.slot(dir).Directory
		switch q.Action {
		case "remove":
			if m.Observe {
				if len(c.Retired) >= maxRetired {
					return operation.ErrConflict
				}
				c.Retired = append(c.Retired, m.cursor())
			}
			c.Members = slices.Delete(c.Members, i, i+1)
			c.Revision++
			return nil
		case "enable", "disable":
			m.Enabled = q.Action == "enable"
		case "upgrade", "rollback":
		default:
			return operation.ErrInvalid
		}
	}
	m.Name = "slot-" + rand.Text()
	m.Generation = c.Revision + 1
	slot := m.slot(dir)
	parent := filepath.Dir(slot.Directory)
	for _, d := range []string{parent, slot.Directory, slot.Credential.Dir} {
		if err := os.Mkdir(d, 0700); err != nil {
			return err
		}
	}
	cred, err := modulehost.InstallCredential(slot.Credential.Dir, m.Profile)
	if err != nil {
		return err
	}
	m.Key = cred.SHA256
	want := modulehost.Desired{Profile: m.Profile, Generation: m.Generation, Enabled: m.Enabled}
	m.Version, err = sup.StagePilot(previous, slot.Directory, want, m.Observe, q.Action == "rollback", pkg)
	if err != nil {
		return err
	}
	if q.Action == "upgrade" && !newerRelease(m.Version, c.Members[i].Version) {
		return operation.ErrConflict
	}
	state, err := modulehost.LoadDesired(slot.Directory)
	if err != nil {
		return err
	}
	m.Manifest = state.Desired.ManifestSHA256
	if err = syncDir(parent); err != nil {
		return err
	}
	if i < 0 {
		c.Members = append(c.Members, m)
	} else {
		c.Members[i] = m
	}
	c.Revision++
	return nil
}

func (c moduleCatalog) check(ctx context.Context, root, dir string, p ModulePlan, profiles []string, sup *modulehost.TrustSupervisor, preflight bool) (ModulePlan, error) {
	groups := make(map[string][]modulehost.Registration)
	for _, m := range c.Members {
		if !slices.Contains(profiles, m.Profile) {
			return ModulePlan{}, operation.ErrInvalid
		}
		slot := m.slot(dir)
		if checkRoot(slot.Directory) != nil {
			return ModulePlan{}, operation.ErrInvalid
		}
		st, err := modulehost.LoadDesired(slot.Directory)
		if err != nil || st.Desired != (modulehost.Desired{Profile: m.Profile, Generation: m.Generation, Enabled: m.Enabled, ManifestSHA256: m.Manifest}) {
			return ModulePlan{}, errors.Join(operation.ErrConflict, err)
		}
		p.Slots = append(p.Slots, slot)
		groups[m.Profile] = append(groups[m.Profile], slot.registration(sup))
	}
	if err := checkLocations(root, p); err != nil {
		return ModulePlan{}, err
	}
	data, err := json.Marshal(p)
	if err != nil || len(data) > 128<<10 {
		return ModulePlan{}, operation.ErrInvalid
	}
	if preflight {
		for name, regs := range groups {
			group, err := modulehost.DiscoverPilot(ctx, name, regs)
			if err != nil {
				return ModulePlan{}, err
			}
			if err = group.Close(); err != nil {
				return ModulePlan{}, err
			}
		}
	}
	return p, ctx.Err()
}

func readModuleRequest(in io.Reader) (ModuleRequest, []byte, error) {
	var q ModuleRequest
	reader := bufio.NewReaderSize(in, 32<<10)
	line, err := reader.ReadSlice('\n')
	if err != nil || json.Unmarshal(line, &q) != nil {
		return q, nil, operation.ErrInvalid
	}
	canonical, err := json.Marshal(q)
	if err != nil || !bytes.Equal(canonical, line[:len(line)-1]) {
		return q, nil, operation.ErrInvalid
	}
	withPackage := q.Action == "install" || q.Action == "upgrade"
	maxSize := 0
	if withPackage {
		maxSize = (16 << 20) + (32 << 10) + 1 + ed25519.SignatureSize
	}
	pkg, err := io.ReadAll(io.LimitReader(reader, int64(maxSize)+1))
	if err != nil || len(pkg) > maxSize || withPackage && len(pkg) == 0 ||
		q.Action != "install" && (q.Requires != nil || q.Observe) {
		return q, nil, operation.ErrInvalid
	}
	switch q.Action {
	case "init", "inspect", "run":
		if q.Profile != "" || q.ID != "" || q.Base != 0 {
			return q, nil, operation.ErrInvalid
		}
	case "install", "upgrade", "rollback", "enable", "disable", "remove":
		if !rpc.ValidID(q.Profile) || !rpc.ValidID(q.ID) {
			return q, nil, operation.ErrInvalid
		}
	default:
		return q, nil, operation.ErrInvalid
	}
	return q, pkg, nil
}

// ModuleCatalog is a local corepilot entry point. Keep the lease through the
// last stopped process. No network request or module can edit an installation.
func ModuleCatalog(ctx context.Context, root string, in io.Reader, emit func(any) error) error {
	if in == nil || emit == nil {
		return operation.ErrInvalid
	}
	q, pkg, err := readModuleRequest(in)
	if err != nil {
		return err
	}
	return catalogCommand(ctx, root, q, pkg, nil, emit)
}

func catalogCommand(ctx context.Context, root string, q ModuleRequest, pkg []byte, stream io.ReadCloser, emit func(any) error) error {
	profiles, err := profileNames(root, true)
	if err != nil {
		return err
	}
	if q.Profile != "" && !slices.Contains(profiles, q.Profile) {
		return operation.ErrInvalid
	}
	p := ModulePlan{Schema: ModulePlanSchema, TrustDir: q.TrustDir, AnchorDir: q.AnchorDir, Domain: q.Domain, Authority: q.Authority}
	if err = checkLocations(root, p); err != nil {
		return err
	}
	path := root + ".modules"
	for _, d := range []string{p.TrustDir, p.AnchorDir} {
		if strings.HasPrefix(d+"/", path+"/") || strings.HasPrefix(path+"/", d+"/") {
			return operation.ErrConflict
		}
	}
	sup, err := modulehost.OpenSignedTrust(p.TrustDir, p.AnchorDir, p.Domain, p.Authority)
	if err != nil {
		return err
	}
	defer sup.Close()
	if err = ctx.Err(); err != nil {
		return err
	}
	if q.Action == "init" {
		if err = os.Mkdir(path, 0700); err != nil {
			return err
		}
		if err = syncDir(filepath.Dir(path)); err != nil {
			return err
		}
	}
	if err = private(path, true); err != nil {
		return err
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	pins, err := json.Marshal(p)
	if err != nil {
		return err
	}
	c := moduleCatalog{Schema: catalogSchema, Revision: 1, Binding: sha256.Sum256(pins)}
	if q.Action != "init" {
		c, err = readCatalog(dir, c.Binding)
		if err != nil {
			return err
		}
		if err = c.reclaim(dir); err != nil {
			return err
		}
	}
	switch q.Action {
	case "run":
		if stream != nil {
			return c.live(ctx, root, dir, p, profiles, sup, stream, emit)
		}
		if len(c.Members) == 0 && len(c.Retired) == 0 {
			return MonitorFleet(ctx, root, emit)
		}
		plan, err := c.check(ctx, root, path, p, profiles, sup, false)
		if err != nil {
			return err
		}
		return runModulePlan(ctx, root, plan, emit, nil, func(boot context.Context, owners []*pilot.Owner) error {
			return c.drain(boot, dir, profiles, owners)
		})
	case "inspect":
	case "init":
		if err = publishCatalog(dir, c); err != nil {
			return err
		}
	default:
		if _, err = c.check(ctx, root, path, p, profiles, sup, false); err != nil {
			return err
		}
		old := c
		old.Members = slices.Clone(c.Members)
		err = c.change(path, sup, q, pkg)
		if err == nil {
			_, err = c.check(ctx, root, path, p, profiles, sup, true)
		}
		if err != nil {
			return errors.Join(err, old.reclaim(dir))
		}
		if err = publishCatalog(dir, c); err != nil {
			return err
		}
		if err = c.reclaim(dir); err != nil {
			return err
		}
	}
	return emit(c.inventory())
}

func (c moduleCatalog) inventory() ModuleInventory {
	result := ModuleInventory{Schema: catalogSchema, Revision: c.Revision}
	for _, m := range c.Members {
		result.Entries = append(result.Entries, m.ModuleEntry)
	}
	return result
}
