// Package panelapi implements the panel wire protocol. Authentication and
// action selection belong to the gateway and must precede Serve.
package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
)

type Encoded []byte
type Handler func(context.Context, map[string]json.RawMessage) (any, error)

func JSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func Serve(w http.ResponseWriter, r *http.Request, path string, post bool, h Handler) {
	reject := func(code int, message string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		JSON(w, map[string]string{"error": message})
	}
	if !post && r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		reject(http.StatusMethodNotAllowed, "Для чтения требуется GET")
		return
	}
	body := map[string]json.RawMessage{}
	if post {
		if r.Method != http.MethodPost || r.Header.Get("X-VG") == "" {
			reject(http.StatusForbidden, "изменения принимаются только POST-запросом из веб-интерфейса")
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			var limit *http.MaxBytesError
			if errors.As(err, &limit) {
				reject(http.StatusRequestEntityTooLarge, "Размер запроса превышает 1 МиБ")
			} else {
				reject(http.StatusBadRequest, "Не удалось прочитать запрос")
			}
			return
		}
		if json.Unmarshal(data, &body) != nil || body == nil || !validActionFields(path, body) {
			reject(http.StatusBadRequest, "Ожидается один корректный объект JSON")
			return
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	query := r.URL.Query()
	body["_flowClient"], _ = json.Marshal(query.Get("client"))
	body["_offset"], _ = json.Marshal(query.Get("offset"))
	body["_service"], _ = json.Marshal(query.Get("service"))
	body["_page"], _ = json.Marshal(query.Get("page"))
	body["_remoteIP"], _ = json.Marshal(host)
	if path == "diag/core-pair" || path == "state" {
		delete(body, "_directIP")
		if r.Header.Get("Forwarded") == "" && r.Header.Get("X-Forwarded-For") == "" {
			body["_directIP"], _ = json.Marshal(host)
		}
	}
	if path == "diag/core-pair" {
		scheme := "http://"
		if r.TLS != nil {
			scheme = "https://"
		}
		body["_origin"], _ = json.Marshal(scheme + r.Host)
	}
	body["_routeProtocol"], _ = json.Marshal(r.Header.Get("X-VG-Route-Confirm"))
	res, err := h(r.Context(), body)
	if err != nil {
		JSON(w, map[string]any{"error": err.Error()})
		return
	}
	// Shared history bytes contain no requester-specific fields. This
	// fast path runs only after the common authentication and method checks.
	if data, ok := res.(Encoded); ok {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
		return
	}
	JSON(w, map[string]any{"ok": true, "result": res})
}
func validActionFields(path string, body map[string]json.RawMessage) bool {
	isString := func(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '"' }
	switch path {
	case "set":
		return isString(body["module"]) && isString(body["key"]) && isString(body["value"])
	case "do":
		if !isString(body["module"]) || !isString(body["action"]) {
			return false
		}
		if raw, ok := body["args"]; ok {
			var args map[string]json.RawMessage
			if json.Unmarshal(raw, &args) != nil || args == nil {
				return false
			}
			for _, v := range args {
				if !isString(v) {
					return false
				}
			}
		}
	}
	return true
}
