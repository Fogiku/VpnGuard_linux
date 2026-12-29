package moduleipc

import (
	"context"
	"io"
	"math"
	"math/bits"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/moduleloader"
)

// Isolation borrows a trusted, preconfigured cgroup v2 directory until Close.
// The owner must keep its limits and membership policy in force. Supplying a
// group always requires atomic placement, with no fallback to the host group.
type Isolation struct {
	RequireCgroup bool
	// MaxTasks is the trusted host ceiling for pids.max (processes and
	// threads). Required with a cgroup, independent of the signed v1
	// manifest, which only describes memory, CPU, queues and file limits.
	MaxTasks uint32
	// RequireNamespaces asks Linux to isolate process IDs, IPC and networking.
	// Refuse the launch if the host disallows unprivileged user namespaces.
	RequireNamespaces bool
	// RequireFilesystem denies host file opens and mutations using Landlock.
	// Pin the launcher service's dedicated non-root host UID and primary GID.
	RequireFilesystem            bool
	FilesystemUID, FilesystemGID uint32
	// PermanentName additionally pins the local sysusers account. Empty
	// permits an ephemeral test identity, never a named permanent binding.
	PermanentName string
	Cgroup        *os.File
}

// NewWithIsolation adds external CPU, memory and task controls to the local
// probe launcher. The zero value uses only the default child restrictions.
func NewWithIsolation(installed *moduleloader.Installed, timeout time.Duration, isolation Isolation) (*Process, error) {
	p, err := New(installed, timeout)
	if err != nil {
		return nil, err
	}
	if !isolation.valid(installed.Verified().Manifest().Limits) {
		return nil, rpc.Denied
	}
	p.isolation = isolation
	return p, nil
}

func (i Isolation) valid(limits manifest.Limits) bool {
	if i.CheckFilesystem() != nil || i.CheckTasks() != nil {
		return false
	}
	if i.Cgroup == nil {
		return true
	}
	fd := int(i.Cgroup.Fd())
	return groupLimits(limits, controller(fd, "memory.max"), controller(fd, "cpu.max"))
}

// CheckTasks can run before reserving a restart, without loading a package.
// Never accept an unbounded controller or a numeric increase past host policy.
func (i Isolation) CheckTasks() error {
	if i.Cgroup == nil {
		if i.RequireCgroup || i.MaxTasks != 0 {
			return rpc.Denied
		}
		return nil
	}
	fd := int(i.Cgroup.Fd())
	var fs unix.Statfs_t
	if i.MaxTasks == 0 || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC ||
		!taskLimit(i.MaxTasks, controller(fd, "pids.max")) {
		return rpc.Denied
	}
	return nil
}

func taskLimit(maxTasks uint32, value string) bool {
	n, err := strconv.ParseUint(value, 10, 32)
	return err == nil && n > 0 && n <= uint64(maxTasks)
}

// Resource ceilings and account bindings can change after startup. Recheck
// before sending each request and before accepting its response. The
// delegated directory descriptor is the authority for membership.
func (p *Process) stillIsolated() bool {
	i := p.isolation
	if i == (Isolation{}) {
		return true
	}
	if !i.valid(p.installed.Verified().Manifest().Limits) {
		return false
	}
	if i.Cgroup == nil {
		return true
	}
	if p.exclusive {
		return slotGroup(int(i.Cgroup.Fd()), p.child.cmd.Process.Pid)
	}
	want := strconv.Itoa(p.child.cmd.Process.Pid)
	for member := range strings.Lines(controller(int(i.Cgroup.Fd()), "cgroup.procs")) {
		if strings.TrimSpace(member) == want {
			return true
		}
	}
	return false
}

func controller(fd int, name string) string {
	return readControl(fd, name, 128)
}

func readControl(fd int, name string, limit int) string {
	n, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(n), name)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)))
	if err != nil || len(data) == limit {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func groupLimits(limits manifest.Limits, memory, cpu string) bool {
	mem, err := strconv.ParseUint(memory, 10, 64)
	if err != nil || mem == 0 || limits.MemoryMiB > math.MaxInt64>>20 || mem > limits.MemoryMiB<<20 {
		return false
	}
	fields := strings.Fields(cpu)
	if len(fields) != 2 {
		return false
	}
	quota, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil || quota == 0 {
		return false
	}
	period, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil || period == 0 {
		return false
	}
	// cpu.max expresses quota per period. The manifest uses ms per second.
	a, b := bits.Mul64(quota, 1000)
	c, d := bits.Mul64(limits.CPUMillis, period)
	return a < c || (a == c && b <= d)
}

// Distinguish a kernel refusal of the final exec from launcher setup
// errors (126). This is only diagnostic, never permission to relax limits.
const execDenied = 125

const launcher = "vpnguard-private-probe-launcher-v1"

func (p *Process) command() (*exec.Cmd, error) {
	l := p.installed.Verified().Manifest().Limits
	if !p.isolation.valid(l) || p.exclusive && !slotGroup(int(p.isolation.Cgroup.Fd()), 0) || l.FDs < 4 || l.MemoryMiB > math.MaxInt64>>20 {
		return nil, rpc.Denied
	}
	// Only the installer chooses the executable descriptor. Re-exec the
	// trusted host first so no untrusted instruction runs before setup.
	image, err := p.installed.Command(context.Background())
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("/proc/self/exe")
	cmd.Args = []string{launcher, strconv.FormatUint(l.FDs, 10), strconv.FormatUint(l.MemoryMiB, 10),
		strconv.FormatUint(min((l.CPUMillis+999)/1000, uint64(runtime.GOMAXPROCS(0))), 10)}
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = image.ExtraFiles
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	uid, gid := p.isolation.FilesystemUID, p.isolation.FilesystemGID
	if p.isolation.RequireNamespaces {
		if os.Geteuid() == 0 || os.Getegid() == 0 {
			return nil, rpc.Denied
		}
		attr := cmd.SysProcAttr
		attr.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC
		// Map only the caller's existing unprivileged account. The module
		// cannot acquire another host identity or create supplementary groups.
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 65534, HostID: os.Geteuid(), Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 65534, HostID: os.Getegid(), Size: 1}}
		attr.GidMappingsEnableSetgroups = false
		if p.isolation.RequireFilesystem {
			uid, gid = 65534, 65534 // only these mappings exist in the child
		}
	}
	cmd.Args = append(cmd.Args, strconv.FormatUint(uint64(uid), 10), strconv.FormatUint(uint64(gid), 10))
	if g := p.isolation.Cgroup; g != nil {
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(g.Fd())
	}
	return cmd, nil
}

// This private argv[0] is set only for a separate, empty-environment
// launcher. Never interpret a module-supplied path, arguments or environment.
func init() {
	if len(os.Args) == 0 || os.Args[0] != launcher {
		return
	}
	runtime.LockOSThread()
	if len(os.Args) == 6 && len(os.Environ()) == 0 && os.Getuid() != 0 && os.Geteuid() == os.Getuid() && os.Getgid() == os.Getegid() {
		execProbe(os.Args[1:])
	}
	os.Exit(126)
}

func execProbe(args []string) {
	fds, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil || fds < 4 {
		return
	}
	memory, err := strconv.ParseUint(args[1], 10, 64)
	if err != nil || memory == 0 || memory > math.MaxInt64>>20 {
		return
	}
	procs, err := strconv.ParseUint(args[2], 10, 32)
	if err != nil || procs == 0 {
		return
	}
	const required = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	seals, err := unix.FcntlInt(3, unix.F_GET_SEALS, 0)
	if err != nil || seals&required != required {
		return
	}
	var caps [2]unix.CapUserData
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	if unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil || unix.Capset(&header, &caps[0]) != nil ||
		unix.CloseRange(3, math.MaxUint32, unix.CLOSE_RANGE_CLOEXEC) != nil {
		return
	}
	uid, uidErr := strconv.ParseUint(args[3], 10, 32)
	gid, gidErr := strconv.ParseUint(args[4], 10, 32)
	if uidErr != nil || gidErr != nil {
		return
	}
	if uid != 0 || gid != 0 {
		if !matchesAccount(uint32(uid), uint32(gid)) || !restrictFilesystem() {
			return
		}
	}
	var maxFD syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &maxFD) != nil {
		return
	}
	fds = min(fds, maxFD.Max)
	if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: fds, Max: fds}) != nil ||
		syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil ||
		syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{}) != nil {
		return
	}
	// Go runtime tuning is advisory. Only the optional external cgroup
	// provides hard CPU and memory controls.
	env := []string{"GOMEMLIMIT=" + strconv.FormatUint(memory, 10) + "MiB", "GOMAXPROCS=" + strconv.FormatUint(procs, 10)}
	if err := syscall.Exec("/proc/self/fd/3", []string{"probe", "--private-pipe-v1"}, env); os.IsPermission(err) {
		os.Exit(execDenied)
	}
}
