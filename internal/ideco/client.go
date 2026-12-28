// internal/ideco/client.go
// Транспорт Ideco NGFW Novum API: cookie-сессия, TLS по CA-файлу,
// обработка 302/401/542, журнал START/RESULT для изменяющих запросов, dry-run.
// Только stdlib. Секреты — только из env.
package ideco

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const maxRespBytes = 8 << 20

var (
	ErrNotLoggedIn  = errors.New("ideco: сессия не открыта")
	ErrUnauthorized = errors.New("ideco: 401 — проверь логин/пароль; аккаунт должен быть без 2FA")
	ErrRedirect     = errors.New("ideco: 302 — сессия потеряна или запрос ушёл на страницу входа")
)

// Config заполняется только из env; дефолтов для секретов нет.
type Config struct {
	BaseURL     string // https://<ip>:8443, без пути
	Login       string
	Password    string
	CAFile      string // PEM для проверки сертификата сервера
	VCEAddr     string // virt_mgmt_addr; пусто = системный контекст
	OutDir      string
	Timeout     time.Duration
	Apply       bool // false = dry-run: изменяющие запросы не отправляются
	AllowDelete bool
}

func LoadConfig() (Config, error) {
	c := Config{
		BaseURL:     strings.TrimSuffix(strings.TrimSpace(os.Getenv("IDECO_BASE_URL")), "/"),
		Login:       os.Getenv("IDECO_LOGIN"),
		Password:    os.Getenv("IDECO_PASSWORD"),
		CAFile:      strings.TrimSpace(os.Getenv("IDECO_CA_FILE")),
		VCEAddr:     strings.TrimSpace(os.Getenv("IDECO_VCE_ADDR")),
		OutDir:      strings.TrimSpace(os.Getenv("IDECO_OUT_DIR")),
		Apply:       os.Getenv("IDECO_APPLY") == "1",
		AllowDelete: os.Getenv("IDECO_ALLOW_DELETE") == "1",
	}
	if c.BaseURL == "" || c.Login == "" || c.Password == "" {
		return c, errors.New("задай IDECO_BASE_URL, IDECO_LOGIN, IDECO_PASSWORD")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return c, errors.New("IDECO_BASE_URL должен быть https://<host>:8443")
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return c, errors.New("IDECO_BASE_URL без пути: методы идут от корня")
	}
	if c.OutDir == "" {
		c.OutDir = "output/ideco"
	}
	sec := 30
	if v := os.Getenv("IDECO_TIMEOUT_SEC"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 300 {
			return c, errors.New("IDECO_TIMEOUT_SEC: целое 1..300")
		}
		sec = n
	}
	c.Timeout = time.Duration(sec) * time.Second
	return c, nil
}

type HTTPError struct {
	Code int
	Path string
	Body string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("ideco: HTTP %d %s: %s", e.Code, e.Path, e.Body)
}

// ValidationError — код 542: валидация не пропустила тело запроса.
type ValidationError struct{ HTTPError }

func (e *ValidationError) Error() string { return "валидация 542: " + e.Body }

// DryRunError — запрос не отправлен, т.к. режим dry-run.
type DryRunError struct{ Op Op }

func (e *DryRunError) Error() string {
	return fmt.Sprintf("DRY-RUN: %s %s (%s) не отправлен", e.Op.Method, e.Op.Pattern, e.Op.Risk)
}

type Client struct {
	cfg    Config
	hc     *http.Client
	prefix string // "" или "/remote/<virt_mgmt_addr>"
	seq    int
	open   bool
}

func New(c Config) (*Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("IDECO_CA_FILE: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("IDECO_CA_FILE: не найдено ни одного сертификата PEM")
		}
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	cl := &Client{cfg: c, hc: &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
		},
		Jar:     jar,
		Timeout: c.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // 302 не маскируем под успех
		},
	}}
	if err := cl.initSeq(); err != nil {
		return nil, err
	}
	return cl, nil
}

func (c *Client) journalPath() string { return filepath.Join(c.cfg.OutDir, "api_journal.jsonl") }

func (c *Client) initSeq() error {
	b, err := os.ReadFile(c.journalPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(ln) != "" {
			c.seq++
		}
	}
	return nil
}

// journal пишет одну строку без меток времени — детерминированно.
func (c *Client) journal(ev map[string]any) error {
	if err := os.MkdirAll(c.cfg.OutDir, 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(c.journalPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	c.seq++
	ev["seq"] = c.seq
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func (c *Client) endpoint(p string, q url.Values) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, "?#") {
		return "", fmt.Errorf("некорректный путь метода: %q", p)
	}
	s := c.cfg.BaseURL + c.prefix + p
	if len(q) > 0 {
		s += "?" + q.Encode()
	}
	return s, nil
}

// Login: системный вход, при IDECO_VCE_ADDR — дополнительно вход в VCE.
func (c *Client) Login() error {
	if err := c.raw("POST", "/web/auth/login", nil,
		map[string]any{"login": c.cfg.Login, "password": c.cfg.Password, "rest_path": "/"}, nil); err != nil {
		return err
	}
	c.open = true
	if c.cfg.VCEAddr == "" {
		return nil
	}
	var vces []struct {
		ID   string `json:"id"`
		Addr string `json:"virt_mgmt_addr"`
	}
	if err := c.raw("GET", "/vce/vces", nil, nil, &vces); err != nil {
		return err
	}
	id := ""
	for _, v := range vces {
		if v.Addr == c.cfg.VCEAddr {
			id = v.ID
			break
		}
	}
	if id == "" {
		return fmt.Errorf("VCE с virt_mgmt_addr=%q не найден", c.cfg.VCEAddr)
	}
	p := "/remote/" + c.cfg.VCEAddr
	if err := c.raw("POST", p+"/web/login_to_vce", nil,
		map[string]any{"utm_login_secret": id, "rest_path": p}, nil); err != nil {
		return err
	}
	c.prefix = p
	return nil
}

func (c *Client) Logout() {
	if c.open {
		_ = c.raw("DELETE", "/web/auth/login", nil, nil, nil)
		c.open = false
	}
}

func (c *Client) Get(p string, q url.Values, out any) error { return c.Request("GET", p, q, nil, out) }
func (c *Client) Post(p string, body, out any) error        { return c.Request("POST", p, nil, body, out) }
func (c *Client) Patch(p string, body, out any) error       { return c.Request("PATCH", p, nil, body, out) }
func (c *Client) Delete(p string, out any) error            { return c.Request("DELETE", p, nil, nil, out) }

// Request — единственная точка выхода в сеть для прикладных операций.
// Для изменяющих методов сначала пишется START (до отправки), затем RESULT.
// Если START записать не удалось, запрос не отправляется.
func (c *Client) Request(method, p string, q url.Values, body, out any) error {
	op, ok := Classify(method, p)
	if !ok {
		return fmt.Errorf("метод %s %s не в реестре: запрещён по умолчанию", method, p)
	}
	if err := CheckPolicy(c.cfg, op); err != nil {
		return err
	}
	if !c.open {
		return ErrNotLoggedIn
	}
	var raw []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = b
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	if op.Risk >= RiskWrite {
		if err := c.journal(map[string]any{
			"event": "START", "method": method, "path": p,
			"risk": op.Risk.String(), "body_sha256": sum,
		}); err != nil {
			return fmt.Errorf("журнал START не записан, запрос отменён: %w", err)
		}
	}
	status, resp, err := c.send(method, p, q, raw)
	if op.Risk >= RiskWrite {
		if jerr := c.journal(map[string]any{
			"event": "RESULT", "method": method, "path": p,
			"risk": op.Risk.String(), "body_sha256": sum,
			"status": status, "resp_id": extractID(resp),
		}); jerr != nil && err == nil {
			return jerr
		}
	}
	if err != nil {
		return err
	}
	if out != nil && len(bytes.TrimSpace(resp)) > 0 {
		if err := json.Unmarshal(resp, out); err != nil {
			return fmt.Errorf("%s %s: ответ не соответствует схеме: %w", method, p, err)
		}
	}
	return nil
}

func (c *Client) raw(method, p string, q url.Values, body, out any) error {
	var raw []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = b
	}
	_, resp, err := c.send(method, p, q, raw)
	if err != nil {
		return err
	}
	if out != nil && len(bytes.TrimSpace(resp)) > 0 {
		return json.Unmarshal(resp, out)
	}
	return nil
}

func (c *Client) send(method, p string, q url.Values, body []byte) (int, []byte, error) {
	u, err := c.endpoint(p, q)
	if err != nil {
		return 0, nil, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	switch {
	case resp.StatusCode == 302:
		return resp.StatusCode, b, ErrRedirect
	case resp.StatusCode == 401:
		return resp.StatusCode, b, ErrUnauthorized
	case resp.StatusCode == 542:
		return resp.StatusCode, b, &ValidationError{HTTPError{Code: 542, Path: p, Body: clip(b)}}
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return resp.StatusCode, b, nil
	default:
		return resp.StatusCode, b, &HTTPError{Code: resp.StatusCode, Path: p, Body: clip(b)}
	}
}

func clip(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 1200 {
		return s[:1200] + "…"
	}
	return s
}

func extractID(b []byte) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	v, ok := m["id"]
	if !ok {
		return ""
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(v, &n) == nil {
		return n.String()
	}
	return ""
}

// ListQuery — параметры данных: значения передаются в GET-строке.
func ListQuery(limit, offset int, sortField, dir string) url.Values {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if offset > 0 {
		q.Set("offset", strconv.Itoa(offset))
	}
	if sortField != "" {
		if dir != "asc" && dir != "desc" {
			dir = "asc"
		}
		b, _ := json.Marshal([]map[string]string{{"field": sortField, "direction": dir}})
		q.Set("sort", string(b))
	}
	return q
}