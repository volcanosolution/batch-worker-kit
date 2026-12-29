package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeoutMs    = 12_000
	maxTimeoutMs        = 25_000
	defaultMaxBodyBytes = 4 * 1024 * 1024
	maxBatchRequests    = 16
)

type jobPayload struct {
	JobRef      string            `json:"job_ref,omitempty"`
	TaskID      string            `json:"task_id,omitempty"`
	ChunkID     string            `json:"chunk_id,omitempty"`
	ChunkIndex  int               `json:"chunk_index,omitempty"`
	Kind        string            `json:"kind"`
	Payload     json.RawMessage   `json:"payload,omitempty"`
	CallbackURL string            `json:"callback_url,omitempty"`
	URL         string            `json:"url,omitempty"`
	Method      string            `json:"method,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	Timeout     int               `json:"timeoutMs,omitempty"`
	MaxBytes    int64             `json:"maxBytes,omitempty"`
	Requests    []jobPayload      `json:"requests,omitempty"`
	Echo        any               `json:"echo,omitempty"`
}

type fetchOutcome struct {
	OK          bool              `json:"ok"`
	Status      int               `json:"status,omitempty"`
	FinalURL    string            `json:"finalUrl,omitempty"`
	ContentType string            `json:"contentType,omitempty"`
	BodyBase64  string            `json:"bodyBase64,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	ErrorCode   string            `json:"errorCode,omitempty"`
}

type jobResult struct {
	JobRef    string         `json:"job_ref,omitempty"`
	TaskID    string         `json:"task_id,omitempty"`
	ChunkID   string         `json:"chunk_id,omitempty"`
	OK        bool           `json:"ok"`
	LatencyMs int64          `json:"latency_ms"`
	Output    any            `json:"output,omitempty"`
	Error     string         `json:"error,omitempty"`
	Batch     []fetchOutcome `json:"batch,omitempty"`
}

type callbackEnvelope struct {
	JobRef string `json:"job_ref"`
	Blob   string `json:"blob"`
}

func decodeKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("missing_key")
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
		base64.RawStdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("invalid_key_len")
}

func encryptEnvelope(key []byte, aad, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func decryptEnvelope(key []byte, aad []byte, token string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(token))
		if err != nil {
			return nil, errors.New("invalid_blob_encoding")
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+gcm.Overhead() {
		return nil, errors.New("blob_too_short")
	}
	return gcm.Open(nil, raw[:ns], raw[ns:], aad)
}

func signCallback(secret string, ts int64, method, pathAndQuery string, body []byte) string {
	bodySum := sha256.Sum256(body)
	canonical := fmt.Sprintf("%d.%s.%s.%s", ts, strings.ToUpper(method), pathAndQuery, hex.EncodeToString(bodySum[:]))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// CGNAT 100.64.0.0/10, benchmark 198.18.0.0/15, reserved >= 240.0.0.0
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return true
		}
		if ip4[0] == 0 || ip4[0] >= 240 {
			return true
		}
	}
	return false
}

func validateTargetURL(raw string, allowLoopback bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid_url")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || u.User != nil {
		return nil, errors.New("invalid_url")
	}
	if u.Scheme == "https" {
		// ok
	} else if u.Scheme == "http" && allowLoopback && (host == "127.0.0.1" || host == "localhost" || host == "::1") {
		return u, nil
	} else {
		return nil, errors.New("disallowed_scheme")
	}
	if !allowLoopback {
		if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return nil, errors.New("blocked_host")
		}
		if ip := net.ParseIP(host); ip != nil && isBlockedIP(ip) {
			return nil, errors.New("blocked_ip")
		}
	}
	return u, nil
}

func newSafeHTTPClient(timeout time.Duration, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("dns_failed")
			}
			for _, ipa := range ips {
				if !allowLoopback && isBlockedIP(ipa.IP) {
					return nil, errors.New("blocked_ip")
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too_many_redirects")
			}
			_, err := validateTargetURL(req.URL.String(), allowLoopback)
			return err
		},
	}
}

func runSingleFetch(ctx context.Context, item jobPayload, allowLoopback bool) fetchOutcome {
	u, err := validateTargetURL(item.URL, allowLoopback)
	if err != nil {
		return fetchOutcome{OK: false, ErrorCode: err.Error()}
	}
	method := strings.ToUpper(strings.TrimSpace(item.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodPost {
		return fetchOutcome{OK: false, ErrorCode: "method_not_allowed"}
	}
	tMs := item.Timeout
	if tMs <= 0 {
		tMs = defaultTimeoutMs
	}
	if tMs > maxTimeoutMs {
		tMs = maxTimeoutMs
	}
	maxB := item.MaxBytes
	if maxB <= 0 || maxB > defaultMaxBodyBytes {
		maxB = defaultMaxBodyBytes
	}
	var bodyReader io.Reader
	if method == http.MethodPost && item.Body != "" {
		bodyReader = strings.NewReader(item.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return fetchOutcome{OK: false, ErrorCode: "request_build_failed"}
	}
	for k, v := range item.Headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "accept" || lk == "accept-language" || lk == "content-type" || lk == "user-agent" {
			req.Header.Set(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "batch-worker-kit/1.0")
	}
	client := newSafeHTTPClient(time.Duration(tMs)*time.Millisecond, allowLoopback)
	resp, err := client.Do(req)
	if err != nil {
		return fetchOutcome{OK: false, ErrorCode: "upstream_failed"}
	}
	defer resp.Body.Close()
	limited, err := io.ReadAll(io.LimitReader(resp.Body, maxB+1))
	if err != nil {
		return fetchOutcome{OK: false, ErrorCode: "read_failed"}
	}
	if int64(len(limited)) > maxB {
		return fetchOutcome{OK: false, ErrorCode: "response_too_large"}
	}
	hdrs := map[string]string{}
	for _, k := range []string{"Etag", "Last-Modified", "Cache-Control", "Retry-After"} {
		if v := resp.Header.Get(k); v != "" {
			hdrs[strings.ToLower(k)] = v
		}
	}
	return fetchOutcome{
		OK:          resp.StatusCode >= 200 && resp.StatusCode < 300,
		Status:      resp.StatusCode,
		FinalURL:    resp.Request.URL.String(),
		ContentType: resp.Header.Get("Content-Type"),
		BodyBase64:  base64.StdEncoding.EncodeToString(limited),
		Headers:     hdrs,
	}
}

func executeEncryptedJob(ctx context.Context, key []byte, jobRef, blob string, allowLoopback bool) (string, error) {
	started := time.Now()
	plain, err := decryptEnvelope(key, []byte(jobRef), blob)
	if err != nil {
		return "", errors.New("decrypt_failed")
	}
	var job jobPayload
	if err := json.Unmarshal(plain, &job); err != nil {
		return "", errors.New("invalid_payload")
	}
	res := jobResult{
		JobRef:  jobRef,
		TaskID:  job.TaskID,
		ChunkID: job.ChunkID,
		OK:      true,
	}
	switch strings.ToLower(strings.TrimSpace(job.Kind)) {
	case "echo", "ping":
		var echoed any = job.Echo
		if len(job.Payload) > 0 {
			var parsed any
			if json.Unmarshal(job.Payload, &parsed) == nil {
				echoed = parsed
			}
		}
		res.Output = map[string]any{"ok": true, "echo": echoed}
	case "http_fetch":
		spec := job
		if len(job.Payload) > 0 {
			var inner jobPayload
			if json.Unmarshal(job.Payload, &inner) == nil && inner.URL != "" {
				spec = inner
			}
		}
		out := runSingleFetch(ctx, spec, allowLoopback)
		res.OK = out.OK
		res.Output = out
		if !out.OK {
			res.Error = out.ErrorCode
		}
	case "http_fetch_batch":
		reqs := job.Requests
		if len(reqs) == 0 && len(job.Payload) > 0 {
			var inner struct {
				Requests []jobPayload `json:"requests"`
			}
			if json.Unmarshal(job.Payload, &inner) == nil {
				reqs = inner.Requests
			}
		}
		n := len(reqs)
		if n > maxBatchRequests {
			n = maxBatchRequests
		}
		outs := make([]fetchOutcome, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(idx int, req jobPayload) {
				defer wg.Done()
				outs[idx] = runSingleFetch(ctx, req, allowLoopback)
			}(i, reqs[i])
		}
		wg.Wait()
		res.Batch = outs
		res.Output = map[string]any{"results": outs}
	default:
		res.OK = false
		res.Error = "unsupported_kind"
	}
	res.LatencyMs = time.Since(started).Milliseconds()
	if res.LatencyMs <= 0 {
		res.LatencyMs = 1
	}
	resJSON, err := json.Marshal(res)
	if err != nil {
		return "", errors.New("marshal_failed")
	}
	return encryptEnvelope(key, []byte(jobRef), resJSON)
}

func postEncryptedCallback(ctx context.Context, cbURL, hmacSecret, jobRef, outBlob string, allowLoopback bool) error {
	u, err := validateTargetURL(cbURL, allowLoopback)
	if err != nil {
		return errors.New("invalid_callback")
	}
	body, err := json.Marshal(callbackEnvelope{JobRef: jobRef, Blob: outBlob})
	if err != nil {
		return errors.New("callback_marshal")
	}
	pq := u.EscapedPath()
	if u.RawQuery != "" {
		pq += "?" + u.RawQuery
	}
	sig := signCallback(hmacSecret, time.Now().Unix(), http.MethodPost, pq, body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("callback_req")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OmniTask-Signature", sig)
	req.Header.Set("User-Agent", "batch-worker-kit/1.0")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("callback_send")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("callback_status")
	}
	return nil
}

func runFromEnv(stdout io.Writer) error {
	allowLoopback := strings.EqualFold(strings.TrimSpace(os.Getenv("ALLOW_LOOPBACK_FOR_TESTS")), "true")
	key, err := decodeKey(os.Getenv("ENVELOPE_KEY_B64"))
	if err != nil {
		fmt.Fprintln(stdout, "status=err")
		return err
	}
	jobRef := strings.TrimSpace(os.Getenv("JOB_REF"))
	blob := strings.TrimSpace(os.Getenv("JOB_BLOB"))
	if jobRef == "" || blob == "" {
		fmt.Fprintln(stdout, "status=err")
		return errors.New("missing_inputs")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	outBlob, err := executeEncryptedJob(ctx, key, jobRef, blob, allowLoopback)
	if err != nil {
		fmt.Fprintln(stdout, "status=err")
		return err
	}
	cbURL := strings.TrimSpace(os.Getenv("CALLBACK_URL"))
	cbSecret := strings.TrimSpace(os.Getenv("CALLBACK_HMAC_SECRET"))
	if cbURL != "" {
		if cbSecret == "" {
			fmt.Fprintln(stdout, "status=err")
			return errors.New("missing_callback_secret")
		}
		if err := postEncryptedCallback(ctx, cbURL, cbSecret, jobRef, outBlob, allowLoopback); err != nil {
			fmt.Fprintln(stdout, "status=err")
			return err
		}
	}
	fmt.Fprintln(stdout, "status=ok")
	return nil
}

func main() {
	if err := runFromEnv(os.Stdout); err != nil {
		os.Exit(1)
	}
}
