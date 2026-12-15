package main

import (
	"encoding/json"
	"errors"
	"time"
)

type apiRegistrar func(string, bool, func(map[string]json.RawMessage) (any, error))
type apiText func(map[string]json.RawMessage, string) string
type apiProtocol func(map[string]json.RawMessage) error

// The common HTTP registrar owns authentication and request limits.
func registerNetworkAPI(api apiRegistrar, str apiText, routeProtocol apiProtocol) {
	api("routes/service-learning", false, func(body map[string]json.RawMessage) (any, error) {
		id := str(body, "_service")
		rtMu.Lock()
		s, ok := rt.Services[id]
		rtMu.Unlock()
		if !ok {
			return nil, errors.New("приложение не сохранено")
		}
		return learnedServices.report(id, s, time.Now()), nil
	})
	api("routes/service-forget", true, func(body map[string]json.RawMessage) (any, error) {
		if err := routeProtocol(body); err != nil {
			return nil, err
		}
		id := str(body, "service")
		rtMu.Lock()
		_, ok := rt.Services[id]
		rtMu.Unlock()
		if !ok {
			return nil, errors.New("приложение не сохранено")
		}
		err := learnedServices.forget(id)
		applySoonWithHistory("очищены наблюдения приложения nDPI", false)
		if err != nil {
			return nil, errors.New("не удалось очистить файл наблюдений nDPI")
		}
		return "Наблюдения удалены", nil
	})
	api("routes/service-dns", false, func(body map[string]json.RawMessage) (any, error) {
		id := str(body, "_service")
		rtMu.Lock()
		s, ok := rt.Services[id]
		rtMu.Unlock()
		if !ok {
			s, ok = serviceTemplates()[id]
		}
		if !ok {
			return nil, errors.New("неизвестное приложение")
		}
		return serviceAnswers(s), nil
	})
	api("routes", true, func(b map[string]json.RawMessage) (any, error) {
		if err := routeProtocol(b); err != nil {
			return nil, err
		}
		var n Routes
		if err := json.Unmarshal(b["routes"], &n); err != nil {
			return nil, err
		}
		return "Маршруты применены, проверяется связь", setRoutesRevision(n, str(b, "_remoteIP"), str(b, "revision"))
	})
	api("routes/validate", true, func(b map[string]json.RawMessage) (any, error) {
		var model Routes
		if err := json.Unmarshal(b["routes"], &model); err != nil {
			return nil, err
		}
		if str(b, "preview") == "1" {
			if err := prepareRouteEdit(&model, str(b, "revision")); err != nil {
				return nil, err
			}
			return map[string]any{"version": 1, "revision": routeRevision(model), "rules": previewRouteRules(model)}, nil
		}
		if err := validateRoutes(&model); err != nil {
			return nil, err
		}
		if err := validateRouteEdits(model); err != nil {
			return nil, err
		}
		return "Правила прошли проверку", nil
	})
	api("network/preview", true, func(b map[string]json.RawMessage) (any, error) {
		var plan InterfacePlan
		if err := json.Unmarshal(b["plan"], &plan); err != nil {
			return nil, err
		}
		preview, err := plan.preview()
		if err != nil {
			return nil, err
		}
		return map[string]string{"interface": plan.Interface, "role": plan.Role, "netplan": string(preview)}, nil
	})
	api("ingress/service", true, func(b map[string]json.RawMessage) (any, error) {
		action := str(b, "action")
		if err := manageIngressService(str(b, "interface"), action, str(b, "_remoteIP"), str(b, "profile")); err != nil {
			return nil, err
		}
		if action == "save-profile" {
			return "Профиль сохранён", nil
		}
		return "Действие передано systemd", nil
	})
	api("ingress/enroll", true, func(b map[string]json.RawMessage) (any, error) {
		if err := routeProtocol(b); err != nil {
			return nil, err
		}
		var req ingressEnrollment
		if err := json.Unmarshal(b["entry"], &req); err != nil {
			return nil, err
		}
		var policy *lanObject
		if raw := b["policy"]; len(raw) != 0 {
			if err := json.Unmarshal(raw, &policy); err != nil || policy == nil {
				return nil, errors.New("неверная политика LAN")
			}
		}
		if err := saveLANEnrollment(req, policy, str(b, "_remoteIP")); err != nil {
			return nil, err
		}
		if req.Type == "router" {
			return "Маршрутизатор зарегистрирован", nil
		}
		if req.Type == "device" {
			return "Устройство добавлено", nil
		}
		return "Локальная сеть добавлена", nil
	})
	api("ingress/preview", true, func(b map[string]json.RawMessage) (any, error) {
		var zone IngressZone
		if err := json.Unmarshal(b["zone"], &zone); err != nil {
			return nil, err
		}
		current, err := configuredIngress()
		if err != nil {
			return nil, err
		}
		data, err := json.Marshal(append(current, zone))
		if err != nil {
			return nil, err
		}
		zones, err := parseCurrentIngress(string(data))
		if err == nil {
			err = validateIngressRoles(zones, egressProviders())
		}
		if err != nil {
			return nil, err
		}
		return map[string]string{ingressConfigKey: string(data)}, nil
	})
	api("modules/lifecycle", true, func(b map[string]json.RawMessage) (any, error) {
		var enabled *bool
		if err := json.Unmarshal(b["enabled"], &enabled); err != nil || enabled == nil {
			return nil, errors.New("укажите требуемое состояние модуля")
		}
		if err := setModuleLifecycle(str(b, "id"), *enabled); err != nil {
			return nil, err
		}
		return "Состояние модуля сохранено", nil
	})
	api("network/try", true, func(b map[string]json.RawMessage) (any, error) {
		var plan InterfacePlan
		if err := json.Unmarshal(b["plan"], &plan); err != nil {
			return nil, err
		}
		return startNetplanChange(plan, str(b, "_remoteIP"))
	})
	api("network/settle", true, func(b map[string]json.RawMessage) (any, error) {
		var confirm *bool
		if err := json.Unmarshal(b["confirm"], &confirm); err != nil || confirm == nil {
			return nil, errors.New("укажите подтверждение или отмену пробы")
		}
		if err := settleNetplanChange(str(b, "id"), str(b, "_remoteIP"), *confirm); err != nil {
			return nil, err
		}
		applySoonWithHistory("завершена проба Netplan", false)
		return "Проба Netplan завершена", nil
	})
}
