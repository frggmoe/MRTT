package main

// Управление сервером из приложения, как в MRTT 1.0: правила маршрутизации,
// группы конфигов с правилом, сброс трафика и локальный SOCKS5 на VPS.

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ru_domains.txt
var ruDomainsTemplate string

// The built-in RU domain list behind template_domains when no --routing-template is given.
func builtinRoutingTemplate() []string {
	var hosts []string
	for _, line := range strings.Split(ruDomainsTemplate, "\n") {
		host, _, _ := strings.Cut(line, "#")
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

type routingRule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	appRouting
}

type clientGroup struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	RoutingRuleID string `json:"routing_rule_id,omitempty"`
}

type localProxyProfile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type localProxyState struct {
	ActiveProfileID string              `json:"active_profile_id"`
	Profiles        []localProxyProfile `json:"profiles"`
}

func (s *localProxyState) active() *localProxyProfile {
	if s == nil || s.ActiveProfileID == "" {
		return nil
	}
	for i := range s.Profiles {
		if s.Profiles[i].ID == s.ActiveProfileID {
			return &s.Profiles[i]
		}
	}
	return nil
}

// effectiveRoutingLocked: the config's own rule (set by the panel) wins, then the rule of its group.
func effectiveRoutingLocked(entry *PasswordEntry) *appRouting {
	if entry == nil {
		return nil
	}
	if entry.AppRouting != nil || entry.GroupID == "" {
		return entry.AppRouting
	}
	for _, group := range db.Groups {
		if group.ID != entry.GroupID {
			continue
		}
		for _, rule := range db.RoutingRules {
			if rule.ID == group.RoutingRuleID {
				raw, _ := json.Marshal(rule.appRouting)
				expanded, err := appRoutingOptions(raw, nil, builtinRoutingTemplate())
				if err == nil {
					return expanded
				}
			}
		}
	}
	return nil
}

func newManageID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// maxAdminBody fits a routing rule with long lists of domains and networks.
const maxAdminBody = 256 << 10

// adminJSON checks the method and token and reads a JSON body (at most maxAdminBody) into v.
func adminJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	setAdminCORSHeaders(w, "GET, POST")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return false
	}
	if !adminAuthorized(r) {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	if r.Method == http.MethodGet || v == nil {
		return true
	}
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAdminBody+1))
	if err != nil || len(body) > maxAdminBody || json.Unmarshal(body, v) != nil {
		writeAdminError(w, http.StatusBadRequest, "ожидается JSON")
		return false
	}
	return true
}

func validName(name string) bool {
	name = strings.TrimSpace(name)
	return name != "" && len(name) <= 64 && !strings.ContainsAny(name, "\r\n")
}

// GET — rules; POST {id?, name, apps_mode, ...} — create or update; POST /delete {id}.
func handleAdminRoutingRules(w http.ResponseWriter, r *http.Request) {
	var in routingRule
	if !adminJSON(w, r, &in) {
		return
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	next := *db
	next.RoutingRules = slices.Clone(db.RoutingRules)
	if r.Method == http.MethodPost {
		if !validName(in.Name) {
			writeAdminError(w, http.StatusBadRequest, "нужно имя правила до 64 символов")
			return
		}
		raw, _ := json.Marshal(in.appRouting)
		if _, err := appRoutingOptions(raw, nil, builtinRoutingTemplate()); err != nil {
			writeAdminError(w, http.StatusBadRequest, err.Error())
			return
		}
		in.Name = strings.TrimSpace(in.Name)
		if in.ID == "" {
			if len(next.RoutingRules) >= 64 {
				writeAdminError(w, http.StatusConflict, "не больше 64 правил")
				return
			}
			in.ID = newManageID()
			next.RoutingRules = append(next.RoutingRules, in)
		} else if i := ruleIndexLocked(in.ID); i >= 0 {
			next.RoutingRules[i] = in
		} else {
			writeAdminError(w, http.StatusNotFound, "правило не найдено")
			return
		}
		if !saveManageChangeLocked(w, &next) {
			return
		}
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{"rules": nonNil(next.RoutingRules)})
}

func handleAdminRoutingRuleDelete(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID string }
	if !adminJSON(w, r, &in) {
		return
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	next := *db
	next.RoutingRules = slices.Clone(db.RoutingRules)
	next.Groups = slices.Clone(db.Groups)
	if i := ruleIndexLocked(in.ID); i >= 0 {
		next.RoutingRules = append(next.RoutingRules[:i], next.RoutingRules[i+1:]...)
		for j := range next.Groups {
			if next.Groups[j].RoutingRuleID == in.ID {
				next.Groups[j].RoutingRuleID = ""
			}
		}
		if !saveManageChangeLocked(w, &next) {
			return
		}
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{"rules": nonNil(next.RoutingRules)})
}

func ruleIndexLocked(id string) int {
	for i, rule := range db.RoutingRules {
		if rule.ID == id {
			return i
		}
	}
	return -1
}

func groupIndexLocked(id string) int {
	for i, group := range db.Groups {
		if group.ID == id {
			return i
		}
	}
	return -1
}

func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// GET — groups; POST {id?, name, routing_rule_id} — create or update.
func handleAdminGroups(w http.ResponseWriter, r *http.Request) {
	var in clientGroup
	if !adminJSON(w, r, &in) {
		return
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	next := *db
	next.Groups = slices.Clone(db.Groups)
	if r.Method == http.MethodPost {
		if !validName(in.Name) || (in.RoutingRuleID != "" && ruleIndexLocked(in.RoutingRuleID) < 0) {
			writeAdminError(w, http.StatusBadRequest, "нужно имя группы и существующее правило")
			return
		}
		in.Name = strings.TrimSpace(in.Name)
		if in.ID == "" {
			if len(next.Groups) >= 64 {
				writeAdminError(w, http.StatusConflict, "не больше 64 групп")
				return
			}
			in.ID = newManageID()
			next.Groups = append(next.Groups, in)
		} else if i := groupIndexLocked(in.ID); i >= 0 {
			next.Groups[i] = in
		} else {
			writeAdminError(w, http.StatusNotFound, "группа не найдена")
			return
		}
		if !saveManageChangeLocked(w, &next) {
			return
		}
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{"groups": nonNil(next.Groups)})
}

func handleAdminGroupDelete(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID string }
	if !adminJSON(w, r, &in) {
		return
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	next := *db
	next.Groups = slices.Clone(db.Groups)
	next.Passwords = maps.Clone(db.Passwords)
	if i := groupIndexLocked(in.ID); i >= 0 {
		next.Groups = append(next.Groups[:i], next.Groups[i+1:]...)
		for pass, entry := range db.Passwords {
			if entry != nil && entry.GroupID == in.ID {
				copy := *entry
				copy.GroupID = ""
				next.Passwords[pass] = &copy
			}
		}
		next.Subscriptions = maps.Clone(db.Subscriptions)
		for id, subscription := range next.Subscriptions {
			if subscription.GroupID == in.ID {
				subscription.GroupID = ""
				next.Subscriptions[id] = subscription
			}
		}
		if !saveManageChangeLocked(w, &next) {
			return
		}
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{"groups": nonNil(next.Groups)})
}

// POST {passwords:[...], group_id} — move configs into a group ("" takes them out).
func handleAdminPasswordsGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Passwords []string `json:"passwords"`
		GroupID   string   `json:"group_id"`
	}
	if !adminJSON(w, r, &in) || r.Method != http.MethodPost {
		if r.Method == http.MethodGet {
			writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	next := *db
	next.Passwords = maps.Clone(db.Passwords)
	if in.GroupID != "" && groupIndexLocked(in.GroupID) < 0 {
		writeAdminError(w, http.StatusNotFound, "группа не найдена")
		return
	}
	for _, pass := range in.Passwords {
		if entry := db.Passwords[pass]; entry != nil {
			copy := *entry
			copy.GroupID = in.GroupID
			next.Passwords[pass] = &copy
		}
	}
	if !saveManageChangeLocked(w, &next) {
		return
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST {passwords:[...]} — zero the traffic counters ("" in the list is the owner's config).
func handleAdminResetTraffic(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Passwords []string `json:"passwords"`
	}
	if !adminJSON(w, r, &in) || r.Method != http.MethodPost {
		if r.Method == http.MethodGet {
			writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	flushRawDeviceTrafficLocked()
	next := *db
	next.Passwords = maps.Clone(db.Passwords)
	next.Devices = maps.Clone(db.Devices)
	for _, pass := range in.Passwords {
		if pass == "" {
			pass = db.MainPassword
		}
		if entry := db.Passwords[pass]; entry != nil {
			copy := *entry
			copy.DownBytes, copy.UpBytes = 0, 0
			next.Passwords[pass] = &copy
		}
		owner := wrapKeyID(pass)
		for id, device := range db.Devices {
			if device == nil {
				continue
			}
			if claimed, valid := deviceOwnerIDLocked(id); valid && claimed == owner {
				copy := *device
				copy.DownBytes, copy.UpBytes = 0, 0
				next.Devices[id] = &copy
			}
		}
	}
	if !saveManageChangeLocked(w, &next) {
		return
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func saveManageChangeLocked(w http.ResponseWriter, next *Database) bool {
	if err := saveDatabase(next); err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to save access database")
		return false
	}
	db = next
	return true
}

func cloneProxyState() *localProxyState {
	if db.LocalProxy == nil {
		return &localProxyState{}
	}
	copy := *db.LocalProxy
	copy.Profiles = slices.Clone(copy.Profiles)
	return &copy
}

// localProxyChange keeps changes of the SOCKS5 profiles in order. The check of a
// SOCKS5 may take seconds and must not hold dbMutex: every client's login needs it.
var localProxyChange sync.Mutex

// changeLocalProxy saves the edited profiles and switches the traffic if the
// active one changed; the saved profiles are put back if that fails. edit
// returns the text of a refusal with its status.
func changeLocalProxy(w http.ResponseWriter, edit func(*localProxyState) (int, string)) bool {
	localProxyChange.Lock()
	defer localProxyChange.Unlock()
	dbMutex.Lock()
	previous, state := db.LocalProxy, cloneProxyState()
	if status, message := edit(state); message != "" {
		dbMutex.Unlock()
		writeAdminError(w, status, message)
		return false
	}
	saved := saveLocalProxyLocked(state)
	dbMutex.Unlock()
	if saved != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to save access database")
		return false
	}
	old, updated := previous.active(), state.active()
	if (old == nil) == (updated == nil) && (old == nil || *old == *updated) {
		return true
	}
	err := localProxyRuntime.apply(updated)
	if err == nil {
		return true
	}
	dbMutex.Lock()
	rollbackErr := saveLocalProxyLocked(previous)
	dbMutex.Unlock()
	if rollbackErr != nil {
		writeAdminError(w, http.StatusInternalServerError, "proxy activation and database rollback failed")
		return false
	}
	writeAdminError(w, http.StatusInternalServerError, err.Error())
	return false
}

func saveLocalProxyLocked(state *localProxyState) error {
	next := *db
	next.LocalProxy = state
	if err := saveDatabase(&next); err != nil {
		return err
	}
	db = &next
	return nil
}

type localProxyView struct {
	localProxyState
	PortListening bool   `json:"port_listening"`
	Error         string `json:"error,omitempty"`
}

func currentLocalProxyView() localProxyView {
	view := localProxyView{localProxyState: localProxyState{Profiles: []localProxyProfile{}}}
	dbMutex.Lock()
	state := db.LocalProxy // Replaced as a whole on a change, never edited.
	dbMutex.Unlock()
	if state != nil {
		view.ActiveProfileID = state.ActiveProfileID
		view.Profiles = nonNil(state.Profiles)
	}
	if active := state.active(); active != nil {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(active.Port)), time.Second); err == nil {
			conn.Close()
			view.PortListening = true
		}
	}
	view.Error = localProxyRuntime.lastError()
	return view
}

// GET — profiles; POST {id?, name, port, username, password} — create or update.
func handleAdminLocalProxy(w http.ResponseWriter, r *http.Request) {
	var in localProxyProfile
	if !adminJSON(w, r, &in) {
		return
	}
	if r.Method == http.MethodPost {
		if !validName(in.Name) || in.Port < 1 || in.Port > 65535 || len(in.Username) > 255 || len(in.Password) > 255 ||
			(in.Username == "") != (in.Password == "") {
			writeAdminError(w, http.StatusBadRequest, "нужны имя, порт 1-65535 и логин с паролем вместе (до 255 символов)")
			return
		}
		in.Name = strings.TrimSpace(in.Name)
		if !changeLocalProxy(w, func(state *localProxyState) (int, string) {
			if in.ID == "" {
				if len(state.Profiles) >= 16 {
					return http.StatusConflict, "не больше 16 профилей"
				}
				in.ID = newManageID()
				state.Profiles = append(state.Profiles, in)
				return 0, ""
			}
			for i := range state.Profiles {
				if state.Profiles[i].ID == in.ID {
					state.Profiles[i] = in
					return 0, ""
				}
			}
			return http.StatusNotFound, "профиль не найден"
		}) {
			return
		}
	}
	writeAdminJSON(w, http.StatusOK, currentLocalProxyView())
}

// POST {id} — delete a profile; the active one is switched off first.
func handleAdminLocalProxyDelete(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID string }
	if !adminJSON(w, r, &in) {
		return
	}
	if !changeLocalProxy(w, func(state *localProxyState) (int, string) {
		if state.ActiveProfileID == in.ID {
			state.ActiveProfileID = ""
		}
		state.Profiles = slices.DeleteFunc(state.Profiles, func(p localProxyProfile) bool { return p.ID == in.ID })
		return 0, ""
	}) {
		return
	}
	writeAdminJSON(w, http.StatusOK, currentLocalProxyView())
}

// POST {id} — send the clients' traffic through this profile; {id:""} switches the proxy off.
func handleAdminLocalProxyActivate(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID string }
	if !adminJSON(w, r, &in) {
		return
	}
	if !changeLocalProxy(w, func(state *localProxyState) (int, string) {
		state.ActiveProfileID = in.ID
		if in.ID != "" && state.active() == nil {
			return http.StatusNotFound, "профиль не найден"
		}
		return 0, ""
	}) {
		return
	}
	writeAdminJSON(w, http.StatusOK, currentLocalProxyView())
}

var errLocalProxyUnsupported = errors.New("локальный прокси недоступен: сервер запущен с --no-nat")

func registerManageAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/admin/monitoring", handleAdminMonitoring)
	mux.HandleFunc("/admin/log", handleAdminLog)
	mux.HandleFunc("/admin/subscriptions", handleAdminSubscriptions)
	mux.HandleFunc("/admin/subscriptions/admit", admitSubscriptionDevice)
	mux.HandleFunc("/admin/routing-rules", handleAdminRoutingRules)
	mux.HandleFunc("/admin/routing-rules/delete", handleAdminRoutingRuleDelete)
	mux.HandleFunc("/admin/groups", handleAdminGroups)
	mux.HandleFunc("/admin/groups/delete", handleAdminGroupDelete)
	mux.HandleFunc("/admin/passwords/group", handleAdminPasswordsGroup)
	mux.HandleFunc("/admin/passwords/reset-traffic", handleAdminResetTraffic)
	mux.HandleFunc("/admin/local-proxy", handleAdminLocalProxy)
	mux.HandleFunc("/admin/local-proxy/delete", handleAdminLocalProxyDelete)
	mux.HandleFunc("/admin/local-proxy/activate", handleAdminLocalProxyActivate)
}
