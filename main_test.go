package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEncryptedRoundtripSilentLogsAndCallback(t *testing.T) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	keyB64 := base64.RawURLEncoding.EncodeToString(key)

	secretMarker := "super-secret-payload-marker-98765"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":"` + secretMarker + `"}`))
	}))
	defer upstream.Close()

	var receivedCB callbackEnvelope
	var receivedSig string
	cbSecret := "callback-hmac-secret-0123456789abcdef"
	cbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedSig = r.Header.Get("X-OmniTask-Signature")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &receivedCB)
		w.WriteHeader(http.StatusOK)
	}))
	defer cbServer.Close()

	jobRef := "ref-test-001"
	innerPayload, _ := json.Marshal(map[string]any{"url": upstream.URL + "/item?tag=" + secretMarker})
	plain, _ := json.Marshal(jobPayload{
		JobRef:  jobRef,
		TaskID:  "task-001",
		ChunkID: "chunk-001",
		Kind:    "http_fetch",
		Payload: innerPayload,
	})
	blob, err := encryptEnvelope(key, []byte(jobRef), plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(blob, secretMarker) {
		t.Fatalf("ciphertext leaked plaintext marker")
	}

	t.Setenv("ALLOW_LOOPBACK_FOR_TESTS", "true")
	t.Setenv("ENVELOPE_KEY_B64", keyB64)
	t.Setenv("JOB_REF", jobRef)
	t.Setenv("JOB_BLOB", blob)
	t.Setenv("CALLBACK_URL", cbServer.URL+"/v1/callbacks/github-actions")
	t.Setenv("CALLBACK_HMAC_SECRET", cbSecret)

	var stdout bytes.Buffer
	if err := runFromEnv(&stdout); err != nil {
		t.Fatalf("runFromEnv failed: %v", err)
	}
	if strings.TrimSpace(stdout.String()) != "status=ok" {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
	if strings.Contains(stdout.String(), secretMarker) || strings.Contains(stdout.String(), upstream.URL) {
		t.Fatalf("stdout leaked sensitive info: %q", stdout.String())
	}
	if receivedSig == "" || receivedCB.JobRef != jobRef {
		t.Fatalf("callback missing signature or jobRef: sig=%q ref=%q", receivedSig, receivedCB.JobRef)
	}
	dec, err := decryptEnvelope(key, []byte(jobRef), receivedCB.Blob)
	if err != nil {
		t.Fatalf("decrypt callback failed: %v", err)
	}
	var res jobResult
	if err := json.Unmarshal(dec, &res); err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("expected OK result, got %+v", res)
	}
}

func TestSSRFBlocksMetadataAndPrivateIPs(t *testing.T) {
	for _, bad := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"https://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1/secret",
		"https://10.0.0.1/internal",
		"https://100.64.0.1/cgnat",
		"http://example.com/non-https",
	} {
		if _, err := validateTargetURL(bad, false); err == nil {
			t.Fatalf("expected SSRF block for %s", bad)
		}
	}
}
