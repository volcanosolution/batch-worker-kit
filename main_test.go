package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func generateTestKey(t *testing.T) ([]byte, string) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	return key, base64.RawURLEncoding.EncodeToString(key)
}

func verifySignatureIndependently(t *testing.T, secret, sigHeaderVal, method, requestURI string, rawBody []byte) {
	t.Helper()
	parts := strings.Split(sigHeaderVal, ",")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "t=") || !strings.HasPrefix(parts[1], "v1=") {
		t.Fatalf("malformed signature header: %q", sigHeaderVal)
	}
	tsStr := strings.TrimPrefix(parts[0], "t=")
	if _, err := strconv.ParseInt(tsStr, 10, 64); err != nil {
		t.Fatalf("invalid signature timestamp %q: %v", tsStr, err)
	}
	gotHex := strings.TrimPrefix(parts[1], "v1=")
	gotMAC, err := hex.DecodeString(gotHex)
	if err != nil {
		t.Fatalf("invalid signature hex %q: %v", gotHex, err)
	}

	sum := sha256.Sum256(rawBody)
	canonical := fmt.Sprintf("%s.%s.%s.%s", tsStr, strings.ToUpper(method), requestURI, hex.EncodeToString(sum[:]))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	expectedMAC := mac.Sum(nil)

	if !hmac.Equal(gotMAC, expectedMAC) {
		t.Fatalf("HMAC mismatch for canonical %q: got=%s want=%s", canonical, gotHex, hex.EncodeToString(expectedMAC))
	}
}

func TestEncryptedRoundtripSilentLogsAndIndependentHMACVerification(t *testing.T) {
	cases := []struct {
		name           string
		envSigHeader   string
		wantHeaderName string
		callbackPath   string
		chunkIndex     int
	}{
		{
			name:           "default_header_with_query_and_zero_chunk_index",
			envSigHeader:   "",
			wantHeaderName: "X-Webhook-Signature",
			callbackPath:   "/callback?mode=async",
			chunkIndex:     0,
		},
		{
			name:           "custom_header_with_root_path_and_nonzero_chunk_index",
			envSigHeader:   "X-Custom-Callback-Signature",
			wantHeaderName: "X-Custom-Callback-Signature",
			callbackPath:   "",
			chunkIndex:     3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, keyB64 := generateTestKey(t)

			secretMarker := "super-secret-payload-marker-98765"
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"data":"` + secretMarker + `"}`))
			}))
			defer upstream.Close()

			var receivedCB callbackEnvelope
			var receivedSig string
			var receivedBody []byte
			var receivedMethod string
			var receivedRequestURI string
			cbSecret := "callback-hmac-secret-0123456789abcdef"
			cbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				receivedSig = r.Header.Get(tc.wantHeaderName)
				receivedMethod = r.Method
				receivedRequestURI = r.URL.RequestURI()
				raw, _ := io.ReadAll(r.Body)
				receivedBody = raw
				_ = json.Unmarshal(raw, &receivedCB)
				w.WriteHeader(http.StatusOK)
			}))
			defer cbServer.Close()

			jobRef := "ref-test-001"
			chunkIdx := tc.chunkIndex
			innerPayload, _ := json.Marshal(map[string]any{"url": upstream.URL + "/item?tag=" + secretMarker})
			plain, _ := json.Marshal(jobPayload{
				JobRef:     jobRef,
				TaskID:     "task-001",
				ChunkID:    "chunk-001",
				ChunkIndex: &chunkIdx,
				Kind:       "http_fetch",
				Payload:    innerPayload,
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
			t.Setenv("CALLBACK_URL", cbServer.URL+tc.callbackPath)
			t.Setenv("CALLBACK_HMAC_SECRET", cbSecret)
			t.Setenv("CALLBACK_SIG_HEADER", tc.envSigHeader)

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
			verifySignatureIndependently(t, cbSecret, receivedSig, receivedMethod, receivedRequestURI, receivedBody)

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
			if res.ChunkIndex == nil || *res.ChunkIndex != tc.chunkIndex {
				t.Fatalf("expected chunk_index=%d, got %v", tc.chunkIndex, res.ChunkIndex)
			}
		})
	}
}

func TestMissingCallbackConfigFailsClosedBeforeExecution(t *testing.T) {
	cases := []struct {
		name     string
		cbURL    string
		cbSecret string
		wantErr  string
	}{
		{
			name:     "missing_callback_url",
			cbURL:    "",
			cbSecret: "secret-value",
			wantErr:  "missing_callback_url",
		},
		{
			name:     "invalid_callback_url",
			cbURL:    "ftp://127.0.0.1/callback",
			cbSecret: "secret-value",
			wantErr:  "invalid_callback",
		},
		{
			name:     "missing_callback_hmac_secret",
			cbURL:    "http://127.0.0.1:18080/callback",
			cbSecret: "",
			wantErr:  "missing_callback_secret",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, keyB64 := generateTestKey(t)

			var upstreamHits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()

			jobRef := "ref-fail-closed"
			plain, _ := json.Marshal(jobPayload{
				JobRef: jobRef,
				Kind:   "http_fetch",
				URL:    upstream.URL + "/should-not-run",
			})
			blob, err := encryptEnvelope(key, []byte(jobRef), plain)
			if err != nil {
				t.Fatal(err)
			}

			t.Setenv("ALLOW_LOOPBACK_FOR_TESTS", "true")
			t.Setenv("ENVELOPE_KEY_B64", keyB64)
			t.Setenv("JOB_REF", jobRef)
			t.Setenv("JOB_BLOB", blob)
			t.Setenv("CALLBACK_URL", tc.cbURL)
			t.Setenv("CALLBACK_HMAC_SECRET", tc.cbSecret)

			var stdout bytes.Buffer
			err = runFromEnv(&stdout)
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("expected error %q, got %v", tc.wantErr, err)
			}
			if strings.TrimSpace(stdout.String()) != "status=err" {
				t.Fatalf("expected status=err, got %q", stdout.String())
			}
			if hits := upstreamHits.Load(); hits != 0 {
				t.Fatalf("expected upstream not to be called before callback validation, got %d hits", hits)
			}
		})
	}
}

func TestBatchSemanticsAndCanonicalOutput(t *testing.T) {
	key, _ := generateTestKey(t)

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/bad":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad"))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer upstream.Close()

	runBatch := func(t *testing.T, job jobPayload) (jobResult, map[string]any) {
		t.Helper()
		plain, err := json.Marshal(job)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := encryptEnvelope(key, []byte(job.JobRef), plain)
		if err != nil {
			t.Fatal(err)
		}
		outBlob, err := executeEncryptedJob(context.Background(), key, job.JobRef, blob, true)
		if err != nil {
			t.Fatalf("executeEncryptedJob failed: %v", err)
		}
		dec, err := decryptEnvelope(key, []byte(job.JobRef), outBlob)
		if err != nil {
			t.Fatalf("decrypt result failed: %v", err)
		}
		var rawMap map[string]any
		if err := json.Unmarshal(dec, &rawMap); err != nil {
			t.Fatal(err)
		}
		if _, hasBatch := rawMap["batch"]; hasBatch {
			t.Fatalf("unexpected duplicate 'batch' field in serialized result: %s", string(dec))
		}
		var res jobResult
		if err := json.Unmarshal(dec, &res); err != nil {
			t.Fatal(err)
		}
		return res, rawMap
	}

	t.Run("empty_batch_rejected", func(t *testing.T) {
		res, _ := runBatch(t, jobPayload{
			JobRef:   "batch-empty",
			Kind:     "http_fetch_batch",
			Requests: []jobPayload{},
		})
		if res.OK || res.Error != "empty_batch" {
			t.Fatalf("expected OK=false error=empty_batch, got %+v", res)
		}
	})

	t.Run("oversized_batch_rejected_without_execution", func(t *testing.T) {
		upstreamHits.Store(0)
		reqs := make([]jobPayload, maxBatchRequests+1)
		for i := range reqs {
			reqs[i] = jobPayload{URL: upstream.URL + "/ok"}
		}
		res, _ := runBatch(t, jobPayload{
			JobRef:   "batch-oversized",
			Kind:     "http_fetch_batch",
			Requests: reqs,
		})
		if res.OK || res.Error != "batch_too_large" {
			t.Fatalf("expected OK=false error=batch_too_large, got %+v", res)
		}
		if hits := upstreamHits.Load(); hits != 0 {
			t.Fatalf("expected 0 upstream hits for oversized batch, got %d", hits)
		}
	})

	t.Run("invalid_nested_batch_payload_rejected", func(t *testing.T) {
		res, _ := runBatch(t, jobPayload{
			JobRef:  "batch-invalid-payload",
			Kind:    "http_fetch_batch",
			Payload: json.RawMessage(`"not-an-object"`),
		})
		if res.OK || res.Error != "invalid_batch_payload" {
			t.Fatalf("expected OK=false error=invalid_batch_payload, got %+v", res)
		}
	})

	t.Run("all_succeeded_single_canonical_output", func(t *testing.T) {
		res, rawMap := runBatch(t, jobPayload{
			JobRef: "batch-all-ok",
			Kind:   "http_fetch_batch",
			Requests: []jobPayload{
				{URL: upstream.URL + "/ok"},
				{URL: upstream.URL + "/ok"},
			},
		})
		if !res.OK || res.Error != "" {
			t.Fatalf("expected OK=true error='', got %+v", res)
		}
		outObj, ok := rawMap["output"].(map[string]any)
		if !ok {
			t.Fatalf("expected output object, got %T", rawMap["output"])
		}
		results, ok := outObj["results"].([]any)
		if !ok || len(results) != 2 {
			t.Fatalf("expected 2 results in output.results, got %#v", outObj["results"])
		}
	})

	t.Run("partial_failure_sets_ok_false", func(t *testing.T) {
		res, rawMap := runBatch(t, jobPayload{
			JobRef: "batch-partial",
			Kind:   "http_fetch_batch",
			Requests: []jobPayload{
				{URL: upstream.URL + "/ok"},
				{URL: upstream.URL + "/bad"},
			},
		})
		if res.OK || res.Error != "batch_partial_failure" {
			t.Fatalf("expected OK=false error=batch_partial_failure, got %+v", res)
		}
		outObj := rawMap["output"].(map[string]any)
		results := outObj["results"].([]any)
		if len(results) != 2 {
			t.Fatalf("expected 2 per-item outcomes, got %d", len(results))
		}
		second := results[1].(map[string]any)
		if second["ok"] != false || second["errorCode"] != "http_502" {
			t.Fatalf("unexpected second item outcome: %#v", second)
		}
	})

	t.Run("all_failed_sets_ok_false", func(t *testing.T) {
		res, _ := runBatch(t, jobPayload{
			JobRef: "batch-all-failed",
			Kind:   "http_fetch_batch",
			Requests: []jobPayload{
				{URL: upstream.URL + "/bad"},
				{URL: upstream.URL + "/err"},
			},
		})
		if res.OK || res.Error != "batch_all_failed" {
			t.Fatalf("expected OK=false error=batch_all_failed, got %+v", res)
		}
	})
}

func TestBatchResultSizeBounded(t *testing.T) {
	key, _ := generateTestKey(t)
	largeChunk := bytes.Repeat([]byte("A"), 3*1024*1024)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(largeChunk)
	}))
	defer upstream.Close()

	chunkIdx := 2
	job := jobPayload{
		JobRef:     "batch-too-big-output",
		TaskID:     "task-big",
		ChunkID:    "chunk-big",
		ChunkIndex: &chunkIdx,
		Kind:       "http_fetch_batch",
		Requests: []jobPayload{
			{URL: upstream.URL + "/1"},
			{URL: upstream.URL + "/2"},
			{URL: upstream.URL + "/3"},
			{URL: upstream.URL + "/4"},
		},
	}
	plain, _ := json.Marshal(job)
	blob, err := encryptEnvelope(key, []byte(job.JobRef), plain)
	if err != nil {
		t.Fatal(err)
	}
	outBlob, err := executeEncryptedJob(context.Background(), key, job.JobRef, blob, true)
	if err != nil {
		t.Fatalf("executeEncryptedJob failed: %v", err)
	}
	dec, err := decryptEnvelope(key, []byte(job.JobRef), outBlob)
	if err != nil {
		t.Fatalf("decryptEnvelope failed: %v", err)
	}
	if len(dec) > maxResultJSONBytes {
		t.Fatalf("decrypted result exceeded bound: %d > %d", len(dec), maxResultJSONBytes)
	}
	var res jobResult
	if err := json.Unmarshal(dec, &res); err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Error != "result_too_large" || res.Output != nil {
		t.Fatalf("expected bounded result_too_large error, got %+v", res)
	}
	if res.ChunkIndex == nil || *res.ChunkIndex != chunkIdx {
		t.Fatalf("expected chunk_index=%d preserved, got %v", chunkIdx, res.ChunkIndex)
	}
}

func TestCallbackRetryOnTransient503AndTransportErrors(t *testing.T) {
	cbSecret := "retry-test-secret-0123456789abcdef"

	t.Run("retries_transient_503_and_succeeds_on_third_attempt", func(t *testing.T) {
		var attempts atomic.Int32
		cbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			raw, _ := io.ReadAll(r.Body)
			verifySignatureIndependently(t, cbSecret, r.Header.Get("X-Webhook-Signature"), r.Method, r.URL.RequestURI(), raw)
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer cbServer.Close()

		err := postEncryptedCallback(context.Background(), cbServer.URL+"/callback", cbSecret, "", "ref-retry-503", "opaque-blob", true)
		if err != nil {
			t.Fatalf("expected callback retry to succeed, got %v", err)
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("expected 3 attempts, got %d", got)
		}
	})

	t.Run("exhausts_retries_on_persistent_503", func(t *testing.T) {
		var attempts atomic.Int32
		cbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer cbServer.Close()

		err := postEncryptedCallback(context.Background(), cbServer.URL+"/callback", cbSecret, "", "ref-retry-fail", "opaque-blob", true)
		if err == nil || err.Error() != "callback_status" {
			t.Fatalf("expected callback_status error, got %v", err)
		}
		if got := attempts.Load(); got != callbackMaxAttempts {
			t.Fatalf("expected %d attempts, got %d", callbackMaxAttempts, got)
		}
	})

	t.Run("does_not_retry_400", func(t *testing.T) {
		var attempts atomic.Int32
		cbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer cbServer.Close()

		err := postEncryptedCallback(context.Background(), cbServer.URL+"/callback", cbSecret, "", "ref-no-retry-400", "opaque-blob", true)
		if err == nil || err.Error() != "callback_status" {
			t.Fatalf("expected callback_status error, got %v", err)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("expected 1 attempt for 400, got %d", got)
		}
	})

	t.Run("retries_transport_drop_and_succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		cbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			if n == 1 {
				hj, ok := w.(http.Hijacker)
				if ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer cbServer.Close()

		err := postEncryptedCallback(context.Background(), cbServer.URL+"/callback", cbSecret, "", "ref-retry-drop", "opaque-blob", true)
		if err != nil {
			t.Fatalf("expected transport retry to succeed, got %v", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("expected 2 attempts, got %d", got)
		}
	})
}

func TestEchoPreservesLargeJSONIntegerPrecision(t *testing.T) {
	key, _ := generateTestKey(t)

	t.Run("payload_object_preserves_64bit_integers", func(t *testing.T) {
		jobRef := "echo-int64-payload"
		rawJob := []byte(`{"job_ref":"` + jobRef + `","kind":"echo","payload":{"id":9007199254740993,"max_u64":18446744073709551615,"nested":{"seq":1234567890123456789}}}`)
		blob, err := encryptEnvelope(key, []byte(jobRef), rawJob)
		if err != nil {
			t.Fatal(err)
		}
		outBlob, err := executeEncryptedJob(context.Background(), key, jobRef, blob, true)
		if err != nil {
			t.Fatalf("executeEncryptedJob failed: %v", err)
		}
		dec, err := decryptEnvelope(key, []byte(jobRef), outBlob)
		if err != nil {
			t.Fatal(err)
		}
		decStr := string(dec)
		for _, exact := range []string{"9007199254740993", "18446744073709551615", "1234567890123456789"} {
			if !strings.Contains(decStr, exact) {
				t.Fatalf("echo output lost exact integer %s: %s", exact, decStr)
			}
		}

		decoder := json.NewDecoder(bytes.NewReader(dec))
		decoder.UseNumber()
		var parsed map[string]any
		if err := decoder.Decode(&parsed); err != nil {
			t.Fatal(err)
		}
		out := parsed["output"].(map[string]any)
		echoed := out["echo"].(map[string]any)
		if echoed["id"].(json.Number).String() != "9007199254740993" {
			t.Fatalf("unexpected echoed id: %v", echoed["id"])
		}
		if echoed["max_u64"].(json.Number).String() != "18446744073709551615" {
			t.Fatalf("unexpected echoed max_u64: %v", echoed["max_u64"])
		}
	})

	t.Run("echo_field_preserves_64bit_integer", func(t *testing.T) {
		jobRef := "echo-int64-direct"
		rawJob := []byte(`{"job_ref":"` + jobRef + `","kind":"echo","echo":9007199254740993}`)
		blob, err := encryptEnvelope(key, []byte(jobRef), rawJob)
		if err != nil {
			t.Fatal(err)
		}
		outBlob, err := executeEncryptedJob(context.Background(), key, jobRef, blob, true)
		if err != nil {
			t.Fatalf("executeEncryptedJob failed: %v", err)
		}
		dec, err := decryptEnvelope(key, []byte(jobRef), outBlob)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(dec), "9007199254740993") {
			t.Fatalf("echo field lost integer precision: %s", string(dec))
		}
	})
}

func TestInvalidNestedFetchPayloadRejected(t *testing.T) {
	key, _ := generateTestKey(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	jobRef := "fetch-invalid-nested"
	plain, _ := json.Marshal(jobPayload{
		JobRef:  jobRef,
		Kind:    "http_fetch",
		URL:     upstream.URL,
		Payload: json.RawMessage(`"not-an-object"`),
	})
	blob, err := encryptEnvelope(key, []byte(jobRef), plain)
	if err != nil {
		t.Fatal(err)
	}
	outBlob, err := executeEncryptedJob(context.Background(), key, jobRef, blob, true)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := decryptEnvelope(key, []byte(jobRef), outBlob)
	if err != nil {
		t.Fatal(err)
	}
	var res jobResult
	if err := json.Unmarshal(dec, &res); err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Error != "invalid_fetch_payload" {
		t.Fatalf("expected invalid_fetch_payload, got %+v", res)
	}
}

func TestSSRFBlocksMetadataAndPrivateIPs(t *testing.T) {
	for _, bad := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"https://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1/secret",
		"https://[::1]/secret",
		"https://localhost/secret",
		"https://service.internal/secret",
		"https://10.0.0.1/internal",
		"https://100.64.0.1/cgnat",
		"http://example.com/non-https",
	} {
		if _, err := validateTargetURL(bad, false); err == nil {
			t.Fatalf("expected SSRF block for %s", bad)
		}
	}
}
