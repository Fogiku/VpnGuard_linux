package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type netplanSources map[string][]byte

func (b netplanBackend) sources(excludeRuntime string) (netplanSources, error) {
	out := make(netplanSources)
	total := 0
	for prefix, dir := range map[string]string{"etc": b.etc, "run": b.runtime, "lib": b.lib} {
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%s не является каталогом Netplan", dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".yaml") || prefix == "run" && name == excludeRuntime {
				continue
			}
			data, err := readNetplanSource(filepath.Join(dir, name))
			if err != nil {
				return nil, err
			}
			total += len(data)
			if len(out) >= 128 || total > 4<<20 {
				return nil, errors.New("превышен размер иерархии Netplan")
			}
			out[filepath.Join(prefix, "netplan", name)] = data
		}
	}
	return out, nil
}

func (s netplanSources) digest() string {
	bytes, _ := json.Marshal(s)
	return digestNetplan(bytes)
}

func (b netplanBackend) sourceDigest(excludeRuntime string) (string, error) {
	source, err := b.sources(excludeRuntime)
	if err != nil {
		return "", err
	}
	return source.digest(), nil
}

func generateNetplan(sources netplanSources) (map[string][]byte, error) {
	root, err := os.MkdirTemp(DataDir, ".netplan-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)
	for path, data := range sources {
		if err = saveNetplanSource(filepath.Join(root, path), data); err != nil {
			return nil, err
		}
	}
	if err = netplanRun(12*time.Second, "generate", "--root-dir", root); err != nil {
		return nil, err
	}
	files := make(map[string][]byte)
	for _, dir := range []string{"run/systemd/network", "run/NetworkManager/system-connections", "run/udev/rules.d"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			files[path], err = readNetplanSource(filepath.Join(root, path))
			if err != nil {
				return nil, err
			}
		}
	}
	return files, nil
}

func netplanNetworkFile(iface string) string {
	return "run/systemd/network/10-netplan-" + iface + ".network"
}

func compareNetplanRender(p InterfacePlan, old, updated, standalone map[string][]byte) error {
	target := netplanNetworkFile(p.Interface)
	if len(updated[target]) == 0 || !bytes.Equal(updated[target], standalone[target]) {
		return errors.New("существующая конфигурация интерфейса конфликтует с планом networkd")
	}
	targetStem := strings.TrimSuffix(target, ".network")
	for _, suffix := range []string{".netdev", ".link"} {
		path := targetStem + suffix
		if !bytes.Equal(updated[path], standalone[path]) {
			return fmt.Errorf("существующее определение %s конфликтует с планом", filepath.Base(path))
		}
	}
	parent := netplanNetworkFile(p.Parent)
	affected := func(path string) bool {
		switch path {
		case target, targetStem + ".netdev", targetStem + ".link":
			return true
		case parent:
			// A VLAN adds a single binding to the existing parent.
			return p.Parent != "" && len(old[parent]) != 0 &&
				bytes.Equal(bytes.Replace(updated[parent], []byte("VLAN="+p.Interface+"\n"), nil, 1), old[parent])
		}
		return false
	}
	for path, prior := range old {
		if !affected(path) && !bytes.Equal(prior, updated[path]) {
			return fmt.Errorf("план затрагивает чужой файл %s", filepath.Base(path))
		}
	}
	for path, next := range updated {
		if !affected(path) && !bytes.Equal(next, old[path]) {
			return fmt.Errorf("план создаёт файл вне области интерфейса %s", filepath.Base(path))
		}
	}
	return nil
}

func (b netplanBackend) preflight(p InterfacePlan, plan []byte) (string, error) {
	source, err := b.sources("")
	if err != nil {
		return "", err
	}
	digest := source.digest()
	prior, err := generateNetplan(source)
	if err != nil {
		return "", err
	}
	key := filepath.Join("run", "netplan", netplanFilename(p.Interface))
	source[key] = plan
	updated, err := generateNetplan(source)
	if err != nil {
		return "", err
	}
	expected, err := generateNetplan(netplanSources{key: plan})
	if err != nil {
		return "", err
	}
	return digest, compareNetplanRender(p, prior, updated, expected)
}
