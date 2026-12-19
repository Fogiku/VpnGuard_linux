package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"vpnguard/internal/panelapi"
	"vpnguard/internal/safecopy"
)

type copyEvidence struct {
	Captured time.Time `json:"capturedUtc"`
	Files    int       `json:"files"`
	Bytes    int       `json:"bytes"`
	Duration int64     `json:"durationMs"`
	Mode     string    `json:"mode"`
}

type archiveEvidence struct {
	copyEvidence
	Checked           time.Time `json:"checkedUtc"`
	MatchesLastExport *bool     `json:"matchesLastExport"`
}

// Serialized by copying. Publish a single immutable snapshot so reports
// never associate an older verification with a newly generated archive.
// Only the digest of the encrypted file lives here, never in the report.
type copyRecords struct {
	latest       *copyEvidence
	exported     *copyEvidence
	archive      *archiveEvidence
	exportDigest *[sha256.Size]byte
}

var copyHistory atomic.Pointer[copyRecords]

func currentCopyRecords() copyRecords {
	if records := copyHistory.Load(); records != nil {
		return *records
	}
	return copyRecords{}
}

var copying atomic.Bool

func checkConfigCopy(ctx context.Context, _ map[string]json.RawMessage) (any, error) {
	_, summary, err := makeConfigCopy(ctx, nil, "/")
	return summary, err
}

// Keep the encryption and verification cost outside gateway mutation locks.
// The LAN self-test never exports files, keys or credentials.
func makeConfigCopy(ctx context.Context, password []byte, root string) ([]byte, *copyEvidence, error) {
	if Sim {
		return nil, nil, errors.New("копирование настроек недоступно в режиме имитации")
	}
	if !copying.CompareAndSwap(false, true) {
		return nil, nil, errors.New("уже идёт проверка копии")
	}
	defer copying.Store(false)
	ctx, release := gatewayCommands.Bind(ctx)
	defer release()
	start := time.Now()
	mode := "encryptedExport"
	if password == nil {
		mode = "memoryTest"
		key := make([]byte, 32)
		rand.Read(key)
		password = []byte(base64.RawStdEncoding.EncodeToString(key))
		clear(key)
		defer clear(password)
	}
	snapshot, err := captureSettings(ctx, root)
	if err != nil {
		return nil, nil, err
	}
	data, err := snapshot.Encrypt(password)
	if err != nil {
		return nil, nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, nil, err
	}
	restored, err := safecopy.Decrypt(bytes.NewReader(data), password, Version)
	if err != nil || !maps.EqualFunc(snapshot.Files, restored.Files, bytes.Equal) {
		return nil, nil, safecopy.ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return nil, nil, err
	}
	stat := &copyEvidence{snapshot.Captured, len(snapshot.Files), snapshot.Size(), time.Since(start).Milliseconds(), mode}
	records := currentCopyRecords()
	records.latest = stat
	if mode == "memoryTest" {
		data = nil
	} else {
		digest := sha256.Sum256(data)
		records.exported = stat
		records.exportDigest = &digest
		records.archive = nil
	}
	copyHistory.Store(&records)
	return data, stat, nil
}

func exportConfigCopy(auth *authThrottle, root string) http.HandlerFunc {
	return protectedCopy(auth, root, false)
}

func protectedCopy(auth *authThrottle, root string, verify bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		reject := func(code int, msg string) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(code)
			panelapi.JSON(w, map[string]string{"error": msg})
		}
		if r.Method != "POST" || r.Header.Get("X-VG") != "1" || !webSSHOrigin(r) {
			reject(403, "для работы с архивом откройте панель по HTTPS или через локальный туннель")
			return
		}
		// A session cookie alone must not permit export of the gateway keys.
		attempt, wait := auth.begin(r.RemoteAddr, time.Now())
		if wait != 0 {
			authLimitHeaders(w, wait)
			reject(429, authLimitMessage)
			return
		}
		var creds struct{ Token, Password string }
		var raw []byte
		var err error
		var archive *bufio.Reader
		if verify {
			// One bounded JSON line followed by the encrypted archive. Never
			// spool user uploads or decrypted files to the live gateway.
			archive = bufio.NewReaderSize(http.MaxBytesReader(w, r.Body, 4096+safecopy.MaxArchive), 4096)
			raw, err = archive.ReadSlice('\n')
		} else {
			raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		}
		valid := err == nil && json.Unmarshal(raw, &creds) == nil
		clear(raw)
		if !valid {
			reject(400, "неверный запрос")
			return
		}
		token := webToken()
		if token == "" || subtle.ConstantTimeCompare([]byte(creds.Token), []byte(token)) != 1 {
			reject(401, "проверьте пароль панели")
			return
		}
		auth.succeeded(attempt)
		if creds.Password == token || !safecopy.ValidPassword([]byte(creds.Password)) {
			reject(400, safecopy.ErrPassword.Error())
			return
		}
		password := []byte(creds.Password)
		defer clear(password)
		if verify {
			if Sim || !copying.CompareAndSwap(false, true) {
				reject(409, "проверка недоступна или уже выполняется")
				return
			}
			defer copying.Store(false)
			ctx, release := gatewayCommands.Bind(r.Context())
			defer release()
			start := time.Now()
			digest := sha256.New()
			snapshot, err := safecopy.Decrypt(io.TeeReader(archive, digest), password, Version)
			for _, data := range snapshot.Files {
				clear(data)
			}
			if err != nil || ctx.Err() != nil {
				reject(400, safecopy.ErrInvalid.Error())
				return
			}
			evidence := &archiveEvidence{
				copyEvidence: copyEvidence{snapshot.Captured.UTC(), len(snapshot.Files), snapshot.Size(), time.Since(start).Milliseconds(), "archiveCheck"},
				Checked:      time.Now().UTC(),
			}
			records := currentCopyRecords()
			if records.exportDigest != nil {
				match := bytes.Equal(records.exportDigest[:], digest.Sum(nil))
				evidence.MatchesLastExport = &match
			}
			records.archive = evidence
			copyHistory.Store(&records)
			panelapi.JSON(w, map[string]any{"result": evidence})
			return
		}
		data, _, err := makeConfigCopy(r.Context(), password, root)
		if err != nil {
			reject(409, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="vpnguard-`+Version+`.vgcopy"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		_, _ = w.Write(data)
	}
}

// Restoration is deliberately offline. The only output is a new directory.
func unpackCopy(filename, target string, stdin io.Reader) error {
	if filename == "" {
		return errors.New("укажите путь к архиву")
	}
	if input, ok := stdin.(*os.File); ok {
		if st, err := input.Stat(); err != nil || st.Mode()&os.ModeCharDevice != 0 {
			return errors.New("передайте пароль через канал ввода, например systemd-ask-password, чтобы скрыть ввод")
		}
	}
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	password, err := io.ReadAll(io.LimitReader(stdin, 259))
	defer clear(password)
	if err != nil || len(password) > 258 {
		return safecopy.ErrInvalid
	}
	password = bytes.TrimSuffix(bytes.TrimSuffix(password, []byte("\n")), []byte("\r"))
	s, err := safecopy.Decrypt(f, password, Version)
	if err != nil {
		return err
	}
	if target == "" {
		return nil
	}
	return s.Restore(target)
}
