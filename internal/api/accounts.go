package api

// Account changes through the API (api.allow_writes: true). Every
// change goes through domainedit: checked against the whole
// configuration, written atomically into the domain file with its
// comments, and followed by a reload. Every change is audited with the
// API key's fingerprint (event account_change). Passwords are hashed
// here and never stored or logged in clear; a generated password is
// returned once, in the response.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/auth"
	"github.com/ostap-mykhaylyak/verta/internal/config"
	"github.com/ostap-mykhaylyak/verta/internal/domainedit"
	"gopkg.in/yaml.v3"
)

// minPassword is the shortest password the API accepts.
const minPassword = 12

type ctxKey int

const keyIDKey ctxKey = 0

func withKeyID(r *http.Request, id string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), keyIDKey, id))
}

func keyIDOf(r *http.Request) string {
	id, _ := r.Context().Value(keyIDKey).(string)
	return id
}

// registerWrites adds the account-changing routes.
func (s *Server) registerWrites(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/users", s.auth(s.writes(s.handleCreateUser)))
	mux.HandleFunc("DELETE /api/v1/users/{email}", s.auth(s.writes(s.handleDeleteUser)))
	mux.HandleFunc("PUT /api/v1/users/{email}/password", s.auth(s.writes(s.handleSetPassword)))
	mux.HandleFunc("POST /api/v1/users/{email}/disable", s.auth(s.writes(s.handleDisable(true))))
	mux.HandleFunc("POST /api/v1/users/{email}/enable", s.auth(s.writes(s.handleDisable(false))))
	mux.HandleFunc("PUT /api/v1/users/{email}/vacation", s.auth(s.writes(s.handleSetVacation)))
	mux.HandleFunc("DELETE /api/v1/users/{email}/vacation", s.auth(s.writes(s.handleDeleteVacation)))
	mux.HandleFunc("POST /api/v1/users/{email}/app-passwords", s.auth(s.writes(s.handleAddAppPassword)))
	mux.HandleFunc("DELETE /api/v1/users/{email}/app-passwords/{name}", s.auth(s.writes(s.handleDeleteAppPassword)))
}

// writes refuses account changes unless they are enabled.
func (s *Server) writes(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.deps.Editor == nil || !s.deps.Config().API.AllowWrites {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "account changes are disabled: set api.allow_writes: true",
			})
			return
		}
		next(w, r)
	}
}

// audit logs one account change.
func (s *Server) audit(r *http.Request, action, user string, attrs ...any) {
	a := append([]any{"event", "account_change", "action", action, "user", user,
		"ip", clientIP(r), "key_id", keyIDOf(r)}, attrs...)
	s.log.Info("account changed", a...)
}

// fail maps an editor error onto a status code.
func fail(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	switch {
	case errors.Is(err, domainedit.ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, domainedit.ErrExists):
		code = http.StatusConflict
	case errors.Is(err, domainedit.ErrInvalid):
		code = http.StatusUnprocessableEntity
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// decode reads a small JSON body, refusing unknown fields.
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && err != io.EOF {
		return err
	}
	return nil
}

// password returns the hash of the given password, or generates one
// (returned in clear once) when none is given.
func password(given string) (hash, generated string, err error) {
	pw := given
	if pw == "" {
		if pw, err = auth.RandomPassword(); err != nil {
			return "", "", err
		}
		generated = pw
	} else if len(pw) < minPassword {
		return "", "", errors.New("password must be at least 12 characters")
	}
	hash, err = auth.HashArgon2id(pw)
	return hash, generated, err
}

func emailParam(r *http.Request) string {
	return strings.ToLower(strings.TrimSpace(r.PathValue("email")))
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Quota    string `json:"quota"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	hash, generated, err := password(req.Password)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.deps.Editor.Create(req.Email, hash, req.Quota); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "create", req.Email)
	out := map[string]string{"status": "created", "email": req.Email}
	if generated != "" {
		out["password"] = generated
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	email := emailParam(r)
	if err := s.deps.Editor.Remove(email); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "delete", email)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "note": "the mail on disk was kept"})
}

func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	email := emailParam(r)
	hash, generated, err := password(req.Password)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.deps.Editor.Update(email, func(a domainedit.Account) error {
		a.Set("password_hash", domainedit.Str(hash))
		return nil
	}); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "password", email)
	out := map[string]string{"status": "password changed"}
	if generated != "" {
		out["password"] = generated
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDisable(disable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email := emailParam(r)
		if err := s.deps.Editor.Update(email, func(a domainedit.Account) error {
			if disable {
				a.Set("disabled", domainedit.Bool(true))
			} else {
				a.Delete("disabled")
			}
			return nil
		}); err != nil {
			fail(w, err)
			return
		}
		action, status := "enable", "enabled"
		if disable {
			action, status = "disable", "disabled: no login and no sending; mail still arrives"
		}
		s.audit(r, action, email)
		writeJSON(w, http.StatusOK, map[string]string{"status": status})
	}
}

func (s *Server) handleSetVacation(w http.ResponseWriter, r *http.Request) {
	var v config.Vacation
	if err := decode(r, &struct {
		From    *string `json:"from"`
		Until   *string `json:"until"`
		Subject *string `json:"subject"`
		Body    *string `json:"body"`
		Days    *int    `json:"days"`
	}{&v.From, &v.Until, &v.Subject, &v.Body, &v.Days}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	email := emailParam(r)
	node, err := domainedit.Value(v)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// The body is prose: a literal block keeps its line breaks readable
	// in the file.
	setStyle(node, "body", yaml.LiteralStyle)
	if err := s.deps.Editor.Update(email, func(a domainedit.Account) error {
		a.Set("vacation", node)
		return nil
	}); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "vacation_set", email, "from", v.From, "until", v.Until)
	writeJSON(w, http.StatusOK, map[string]string{"status": "vacation set"})
}

func (s *Server) handleDeleteVacation(w http.ResponseWriter, r *http.Request) {
	email := emailParam(r)
	if err := s.deps.Editor.Update(email, func(a domainedit.Account) error {
		a.Delete("vacation")
		return nil
	}); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "vacation_off", email)
	writeJSON(w, http.StatusOK, map[string]string{"status": "vacation removed"})
}

func (s *Server) handleAddAppPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string   `json:"name"`
		Protocols []string `json:"protocols"`
		Expires   string   `json:"expires"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	email := emailParam(r)
	hash, pw, err := password("")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	entry, err := domainedit.Value(config.AppPassword{
		Name: req.Name, PasswordHash: hash, Protocols: req.Protocols, Expires: req.Expires,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.deps.Editor.Update(email, func(a domainedit.Account) error {
		list := a.Get("app_passwords")
		if list == nil || list.Kind != yaml.SequenceNode {
			list = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			a.Set("app_passwords", list)
		}
		for _, n := range list.Content {
			if appName(n) == strings.ToLower(req.Name) {
				return domainedit.ErrExists
			}
		}
		list.Content = append(list.Content, entry)
		return nil
	}); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "app_password_add", email, "credential", req.Name)
	writeJSON(w, http.StatusCreated, map[string]string{
		"status": "created", "name": req.Name, "password": pw,
		"note": "shown once: it cannot be read back",
	})
}

func (s *Server) handleDeleteAppPassword(w http.ResponseWriter, r *http.Request) {
	email, name := emailParam(r), strings.ToLower(strings.TrimSpace(r.PathValue("name")))
	if err := s.deps.Editor.Update(email, func(a domainedit.Account) error {
		list := a.Get("app_passwords")
		if list == nil {
			return domainedit.ErrNotFound
		}
		for i, n := range list.Content {
			if appName(n) == name {
				list.Content = append(list.Content[:i], list.Content[i+1:]...)
				if len(list.Content) == 0 {
					a.Delete("app_passwords")
				}
				return nil
			}
		}
		return domainedit.ErrNotFound
	}); err != nil {
		fail(w, err)
		return
	}
	s.audit(r, "app_password_revoke", email, "credential", name)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "name": name})
}

// appName returns an app_passwords entry's name, lower case.
func appName(n *yaml.Node) string {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "name" {
			return strings.ToLower(strings.TrimSpace(n.Content[i+1].Value))
		}
	}
	return ""
}

func setStyle(m *yaml.Node, key string, style yaml.Style) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key && strings.Contains(m.Content[i+1].Value, "\n") {
			m.Content[i+1].Style = style
		}
	}
}

// userInfo is the account summary the API lists (never a hash).
type userInfo struct {
	Email        string   `json:"email"`
	Type         string   `json:"type"`
	CanSubmit    bool     `json:"can_submit"`
	Disabled     bool     `json:"disabled,omitempty"`
	AppPasswords []string `json:"app_passwords,omitempty"`
	Vacation     bool     `json:"vacation_active,omitempty"`
}

func describeUser(u config.User, now time.Time) userInfo {
	info := userInfo{Email: u.Email, Type: u.Type, CanSubmit: u.PasswordHash != "" || len(u.AppPasswords) > 0,
		Disabled: u.Disabled, Vacation: u.Vacation.Active(now)}
	for _, p := range u.AppPasswords {
		info.AppPasswords = append(info.AppPasswords, p.Name)
	}
	return info
}
