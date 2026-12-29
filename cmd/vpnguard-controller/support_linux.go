package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"vpnguard/internal/controller"
)

// Use only for --pilot-observe. The private control input and the full
// report stream never enter the support directory.
type observationSink struct {
	dir string
	out io.Writer
}

func (w observationSink) Write(data []byte) (int, error) {
	var r controller.Report
	if err := json.Unmarshal(data, &r); err != nil {
		return 0, err
	}
	st, err := os.Lstat(w.dir)
	if err != nil || !filepath.IsAbs(w.dir) || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return 0, os.ErrPermission
	}
	v := struct {
		State string
		Live  *controller.Live
	}{State: r.State}
	if r.State == "online" && r.Live != nil {
		v.Live = &controller.Live{AtMS: r.Live.AtMS, Revision: r.Live.Revision, Generation: r.Live.Generation, Ready: r.Live.Ready}
		v.Live.Rights.Queued = r.Live.Rights.Queued
		v.Live.Rights.QueueLimit = r.Live.Rights.QueueLimit
		v.Live.Rights.Modules = r.Live.Rights.Modules
	}
	f, err := os.CreateTemp(w.dir, ".observation-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(v)
	closeErr := f.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if err = os.Rename(f.Name(), filepath.Join(w.dir, "latest.json")); err != nil {
		return 0, err
	}
	return w.out.Write(data)
}
func observerOutput() io.Writer {
	if dir := os.Getenv("VPNGUARD_OBSERVATION_DIR"); dir != "" {
		return observationSink{dir: dir, out: os.Stdout}
	}
	return os.Stdout
}
