package main

import (
	"bytes"
	stdctx "context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type zapretProposal struct {
	Status string   `json:"status"`
	Steps  []string `json:"steps"`
	Reason string   `json:"reason"`
}
type draftTrial struct {
	Finished string `json:"finished"`
	Outcome  string `json:"outcome"`
	Detail   string `json:"detail"`
}

type zapretDraft struct {
	FailureSince int64           `json:"failureSince,omitempty"`
	FailureKey   string          `json:"failureKey,omitempty"`
	FlowSamples  []discordSample `json:"flowSamples,omitempty"`
	Trial        *draftTrial     `json:"trial,omitempty"`
	zapretProposal
	Base       string `json:"base,omitempty"`
	Scenario   string `json:"scenario,omitempty"`
	Model      string `json:"model,omitempty"`
	Created    string `json:"created,omitempty"`
	BaseSHA256 string `json:"baseSha256,omitempty"`
	Original   string `json:"original"`
	Args       string `json:"args,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

const latestDraftFile = "zapret-draft.json"

func readLatestDraft() (zapretDraft, error) {
	var draft zapretDraft
	data, err := os.ReadFile(filepath.Join(DataDir, latestDraftFile))
	if errors.Is(err, os.ErrNotExist) {
		return draft, errors.New("сохранённого черновика пока нет")
	}
	if err != nil {
		return draft, err
	}
	if err := json.Unmarshal(data, &draft); err != nil {
		return draft, errors.New("не удалось прочитать сохранённый черновик")
	}
	args, err := compileDraftSteps(draft.Steps)
	if err != nil || draft.Status != "draft" || draft.Args != args || draft.SHA256 != draftHash(args) {
		return zapretDraft{}, errors.New("содержимое черновика не соответствует сохранённой ревизии")
	}
	draft.BaseSHA256 = draftHash(draft.Original)
	return draft, nil
}

func testSavedDraft(revision string) (draftTrial, error) {
	var trial draftTrial
	if !strategyEnabled() {
		return trial, errStrategyModule
	}
	if !draftRequest.TryLock() {
		return trial, errors.New("черновик занят, повторите проверку позже")
	}
	defer draftRequest.Unlock()
	draft, err := readLatestDraft()
	if err != nil {
		return trial, err
	}
	if revision != draft.SHA256 {
		return trial, errors.New("черновик изменился, откройте последнюю ревизию")
	}
	id := beginAI(draft.Model, draft.Scenario, "Испытание черновика "+draft.SHA256[:12])
	message, err := trialZapretArgs("ИИ-черновик", draft.Args, "http")
	if errors.Is(err, errZapretTrialBusy) {
		finishAIEvent(id, err.Error())
		return trial, err
	}
	trial.Finished = time.Now().UTC().Format(time.RFC3339)
	switch {
	case err != nil:
		trial.Outcome = "failed"
		detail := []rune(err.Error())
		if len(detail) > 1024 {
			detail = append(detail[:1024], '…')
		}
		trial.Detail = string(detail)
	case Sim:
		trial.Outcome = "simulated"
		trial.Detail = message
	default:
		trial.Outcome = "passed"
		trial.Detail = message
	}
	finishAIEvent(id, trial.Detail)
	draft.Trial = &trial
	if err := saveJSON(latestDraftFile, draft); err != nil {
		return trial, fmt.Errorf("не удалось сохранить результат проверки: %w", err)
	}
	return trial, nil
}

func draftHash(args string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(args+"\n")))
}

func compileDraftSteps(steps []string) (string, error) {
	if len(steps) == 0 || len(steps) > len(zapretStepArgs) {
		return "", errors.New("неверное число шагов профиля")
	}
	args := []string{zapretBaseArgs}
	seen := map[string]bool{}
	for i, step := range steps {
		if step == "quic_initial" {
			if i == 0 || i != len(steps)-1 {
				return "", errors.New("шаг QUIC должен идти последним после TLS")
			}
			args[0] = strings.Replace(zapretBaseArgs, "--payload=", "--filter-tcp=443 --payload=", 1)
		}
		arg, ok := zapretStepArgs[step]
		if !ok || seen[step] {
			return "", errors.New("неизвестный или повторный шаг профиля")
		}
		seen[step] = true
		args = append(args, arg)
	}
	return strings.Join(args, " "), nil
}

var draftRequest sync.Mutex

func generateZapretDraft(base, scenario, symptom, model, endpoint string, samples ...discordSample) (draft zapretDraft, failure error) {
	id := beginAI(model, scenario, symptom)
	defer func() {
		updateAI(id, func(e *aiEntry) {
			e.Finished = time.Now().UTC().Format(time.RFC3339)
			switch {
			case failure != nil:
				e.State = failure.Error()
			case draft.Status == "draft":
				e.State = "Сохранён черновик · " + draft.SHA256
			default:
				e.State = draft.Reason
			}
		})
	}()
	for _, p := range draftBaselines() {
		if p.Name == base {
			draft.Original = p.Args
			break
		}
	}
	if symptom == "reserve_capacity" && draft.Original == "" {
		var saved []zStrategy
		if loadJSON("zapret2.json", &saved) {
			for _, s := range saved {
				if s.Name == base {
					draft.Original = s.Args
					break
				}
			}
		}
	}
	if draft.Original == "" || (scenario != "youtube" && scenario != "discord") || (symptom != "reserve_capacity" && symptom != "unknown" && symptom != "failed" && symptom != "intermittent" && symptom != "tcp_without_observed_reply" && symptom != "flow_without_observed_reply") {
		return draft, errors.New("проверьте исходный профиль, сценарий и наблюдение")
	}
	if symptom == "unknown" {
		draft.Status = "need_data"
		draft.Reason = "Проверьте выбранное приложение и независимый HTTPS-сайт на одном устройстве."
		return draft, nil
	}
	model = strings.TrimSpace(model)
	if model == "" {
		return draft, errors.New("выберите «Настроить локальный ИИ» и дождитесь загрузки модели")
	}
	if strings.HasSuffix(strings.ToLower(model), ":cloud") || strings.HasSuffix(strings.ToLower(model), "-cloud") {
		return draft, errors.New("выберите локально установленную модель Ollama")
	}
	if !draftRequest.TryLock() {
		return draft, errors.New("черновик занят, повторите генерацию позже")
	}
	defer draftRequest.Unlock()
	draftActivity.Lock()
	draftActivity.running = scenario
	draftActivity.Unlock()
	defer func() {
		draftActivity.Lock()
		defer draftActivity.Unlock()
		draftActivity.at = time.Now()
		draftActivity.running = ""
		switch {
		case failure != nil:
			draftActivity.last = "Ошибка генерации · " + failure.Error()
		case draft.Status == "draft":
			draftActivity.last = "Создан черновик · " + scenario
		default:
			draftActivity.last = "Нужен дополнительный замер · " + scenario
		}
	}()
	context := map[string]any{"baseline": base, "scenario": scenario, "device_observation": symptom, "diagnostics": readDiagnosticSnapshotV1()}
	if counts := flowsMod.unansweredByApp(); len(counts) > 0 {
		context["zapret_flows_without_observed_reply_two_snapshots"] = counts
	}
	context["services_to_preserve"] = []string{"youtube", "discord_gateway"}
	if len(samples) > 0 {
		context["client_tcp_observations"] = samples
		draft.FlowSamples = samples
	}
	var existing map[string]bool
	if symptom == "reserve_capacity" {
		existing = map[string]bool{}
		var profiles []zStrategy
		loadJSON("zapret2.json", &profiles)
		var used []string
		for _, profile := range profiles {
			if eligiblePoolArgs(profile.Args) {
				used = append(used, strategySteps(profile.Args))
				existing[reserveFamily(profile.Args)] = true
			}
		}
		if last, err := readLatestDraft(); err == nil && last.FailureSince > 0 && last.FailureKey == (&zapret2{}).poolKey(last.Args) && !existing[reserveFamily(last.Args)] {
			used = append(used, strategySteps(last.Args))
			existing[reserveFamily(last.Args)] = true
		}
		state := loadSearch((&zapret2{}).poolKey(draft.Original), time.Now())
		for family := range state.Families {
			if !existing[family] && !strings.HasPrefix(family, videoFamily) && !strings.HasPrefix(family, discordFamily) {
				used = append(used, family)
				existing[family] = true
			}
		}
		context["existing_profiles_to_exclude"] = used
	}
	if last, err := readLatestDraft(); err == nil && last.Original == draft.Original {
		m := mod("zapret").(*zapret2)
		m.tk.Lock()
		if m.poolDraftAttempt == last.SHA256+last.Created && m.poolDraftResult != "" {
			context["latest_trial"] = map[string]any{"steps": last.Steps, "result": m.poolDraftResult}
		}
		m.tk.Unlock()
	}
	network := (&zapret2{}).mediaNetwork()
	context["recent_trials"] = searchFeedback(network)
	experience := learnedProfiles(network)
	if len(experience) > 0 {
		context["measured_profile_history"] = experience
	}
	input, _ := json.Marshal(context)
	const instruction = `Предложи один экспериментальный профиль для указанной проблемы. Верни JSON с полями status, steps и reason. Для status=draft составь новый упорядоченный список из шагов fake, multisplit, multidisorder, hostfakesplit, fakedsplit, fakeddisorder, quic_initial, без повторов. quic_initial допустим только последним после TLS и добавляет отдельную обработку UDP. Для резерва выбери иной набор механизмов: перестановка тех же шагов не занимает отдельный слот. Запрещено копировать готовые списки [fake], [fake,multisplit], [multidisorder], [hostfakesplit]. В reason кратко по-русски опиши гипотезу и что измерить на устройстве. Если есть measured_profile_history, используй опыт измерений шлюза: учитывай число полных успехов и попыток, отличай проверку сайтов от испытания резерва с браузером. Предложи новую комбинацию и поясни, какое наблюдение привело к выбору. Сравни recent_trials по этапам YouTube (yt_) и Discord (dc_). Сохрани успешные этапы, назови проверяемое изменение. unknown и shared не доказывают отказ стратегии. STUN и HTTP/3 не проверяют реальный медиасеанс. Это гипотеза без измерения эффективности. Если данных мало, верни status=need_data, пустой steps и укажи недостающий замер.`
	payload, _ := json.Marshal(map[string]any{"model": model, "stream": false, "format": "json", "keep_alive": "0s", "options": map[string]int{"num_ctx": 4096, "num_predict": 384, "num_thread": 2}, "messages": []map[string]string{{"role": "system", "content": instruction}, {"role": "user", "content": string(input)}}})
	client := http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	updateAI(id, func(e *aiEntry) { e.Request = payload; e.State = "Ожидание ответа Ollama" })
	resp, err := postAI(&client, endpoint, payload)
	if err != nil {
		return draft, ollamaRequestError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return draft, fmt.Errorf("ошибка запроса. Ollama вернул HTTP %d; проверьте имя и наличие модели", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
	updateAI(id, func(e *aiEntry) { e.Response = string(raw) })
	var envelope struct {
		Done    bool
		Message struct{ Content string }
	}
	if err != nil {
		return draft, ollamaRequestError(err)
	}
	if len(raw) > 16384 || json.Unmarshal(raw, &envelope) != nil || !envelope.Done || json.Unmarshal([]byte(envelope.Message.Content), &draft.zapretProposal) != nil {
		return draft, errors.New("модель вернула неполный или некорректный JSON")
	}
	draft.Reason = strings.TrimSpace(draft.Reason)
	if draft.Reason == "" || len(draft.Reason) > 2048 {
		return draft, errors.New("модель не дала краткого обоснования")
	}
	if draft.Status == "need_data" && len(draft.Steps) == 0 {
		return draft, nil
	}
	if draft.Status != "draft" {
		return draft, errors.New("неверный статус черновика")
	}
	args, err := compileDraftSteps(draft.Steps)
	if err != nil {
		return draft, err
	}
	if existing[reserveFamily(args)] {
		return draft, errors.New("ИИ повторил уже известное семейство. Дубликат пропущен")
	}
	for _, p := range draftBaselines() {
		if p.Args == args {
			return draft, errors.New("модель повторила встроенный профиль; новый черновик не создан")
		}
	}
	draft.Args = args
	draft.SHA256 = draftHash(args)
	draft.BaseSHA256 = draftHash(draft.Original)
	draft.Base, draft.Model, draft.Scenario = base, model, scenario
	draft.Created = time.Now().UTC().Format(time.RFC3339)
	if err := saveJSON(latestDraftFile, draft); err != nil {
		return draft, fmt.Errorf("не удалось сохранить черновик: %w", err)
	}
	if !Sim && cfgBool("zapret.reservePool", false) && symptom != "reserve_capacity" {
		m := mod("zapret").(*zapret2)
		workers.Go(func() {
			m.tk.Lock()
			defer m.tk.Unlock()
			if cfgBool("zapret.enabled", true) {
				m.maintainPool(m.index(m.running))
			}
		})
	}
	return draft, nil
}

func ollamaRequestError(err error) error {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return errors.New("ошибка запроса. Ollama отклонил соединение: проверьте службу ollama на шлюзе")
	}
	var e net.Error
	if errors.As(err, &e) && e.Timeout() {
		return errors.New("истекло время ожидания ответа Ollama при генерации (лимит запроса 10 минут)")
	}
	return fmt.Errorf("ошибка обмена с Ollama: %w", err)
}

func postAI(client *http.Client, endpoint string, payload []byte) (*http.Response, error) {
	return postAIContext(workers.Context(), client, endpoint, payload)
}
func postAIContext(ctx stdctx.Context, client *http.Client, endpoint string, payload []byte) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	return client.Do(r)
}
