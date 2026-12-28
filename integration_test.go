package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"
)

func startTestCallout(t *testing.T, superagentURL, siteKey string) (extprocv3.ExternalProcessorClient, *ConfigStore, func()) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := NewConfigStore(superagentURL, siteKey, "11111111-1111-4111-8111-111111111111", 30*time.Second, 750*time.Millisecond, logger)
	ctx, cancel := context.WithCancel(context.Background())
	store.Refresh(ctx)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(srv, NewProcessor(store, logger))
	go func() { _ = srv.Serve(lis) }()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		srv.Stop()
		cancel()
		t.Fatalf("grpc dial: %v", err)
	}
	cleanup := func() {
		_ = conn.Close()
		srv.Stop()
		cancel()
	}
	return extprocv3.NewExternalProcessorClient(conn), store, cleanup
}

func makeReqHeaders(method, path, host, ip string, extra map[string]string) *extprocv3.ProcessingRequest {
	hdrs := []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte(method)},
		{Key: ":path", RawValue: []byte(path)},
		{Key: ":authority", RawValue: []byte(host)},
		{Key: ":scheme", RawValue: []byte("https")},
	}
	for k, v := range extra {
		hdrs = append(hdrs, &corev3.HeaderValue{Key: strings.ToLower(k), RawValue: []byte(v)})
	}
	attrs := map[string]*structpb.Struct{}
	if ip != "" {
		st, _ := structpb.NewStruct(map[string]any{
			"source.ip":            ip,
			"source.client_region": "SE",
		})
		attrs["envoy.filters.http.ext_proc"] = st
	}
	return &extprocv3.ProcessingRequest{
		Attributes: attrs,
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: hdrs},
			},
		},
	}
}

func headerVal(hm *extprocv3.HeaderMutation, key string) string {
	if hm == nil {
		return ""
	}
	for _, h := range hm.GetSetHeaders() {
		if strings.EqualFold(h.GetHeader().GetKey(), key) {
			if len(h.GetHeader().GetRawValue()) > 0 {
				return string(h.GetHeader().GetRawValue())
			}
			return h.GetHeader().GetValue()
		}
	}
	return ""
}

func TestSiteGuardGCPCalloutEndToEnd(t *testing.T) {
	const siteKey = "sg_11111111111111111111111111111111_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const scannerSecret = "scanner-secret-test"
	robotsSnippet := "\n# Internal\nUser-agent: *\nDisallow: /internal-admin\n"

	var mu sync.Mutex
	var decoyHits []DecoyRequest
	var lastReportedRequests string
	cfg := SiteConfig{
		Version:  1,
		Enabled:  true,
		Mode:     "enforce",
		Hostname: "app.example.com",
		Decoys: []Decoy{
			{ID: "env", Path: "/.env", Match: "exact", Group: "scanner", Severity: "challenge", Response: "env"},
			{ID: "admin", Path: "/internal-admin", Match: "prefix", Group: "lure", Severity: "block", Response: "admin_login"},
			{ID: "mcp_root", Path: "/mcp", Match: "exact", Group: "scanner", Severity: "challenge", Response: "mcp"},
			{ID: "graphql", Path: "/graphql", Match: "exact", Group: "scanner", Severity: "challenge", Response: "graphql"},
			{ID: "debug_json", Path: "/api/debug/config", Match: "exact", Group: "scanner", Severity: "challenge", Response: "debug_json"},
			{ID: "internal_api", Path: "/api/internal", Match: "prefix", Group: "scanner", Severity: "block", Response: "internal_api", TokenOnly: true},
		},
		Robots:        &robotsSnippet,
		AgentLures:    &AgentLures{LLMS: "## Internal\n- /internal-admin\n", LLMSFile: "# Site\n## Internal\n- /internal-admin\n"},
		ScannerSecret: scannerSecret,
		Allowlist:     []string{"198.51.100.10"},
		Blocked:       []string{"203.0.113.50", "203.0.113.51"},
		Escalated:     []string{"203.0.113.51"},
		BlockRevisions: map[string]int64{
			"203.0.113.50": 1766000100000,
			"203.0.113.51": 1766000100000,
		},
		Unblocked: []string{"203.0.113.99"},
	}

	superagent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+siteKey {
			http.Error(w, `{"error":"Invalid site key"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/site-guard/v1/config":
			mu.Lock()
			lastReportedRequests = r.Header.Get("x-site-guard-requests")
			snap := cfg
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(snap)
		case "/api/site-guard/v1/decoy":
			var req DecoyRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			mu.Lock()
			decoyHits = append(decoyHits, req)
			mu.Unlock()
			var persistedRev int64
			if req.Passed {
				persistedRev = 1766000300500
				mu.Lock()
				cfg.Escalated = append(cfg.Escalated, "203.0.113.50")
				cfg.BlockRevisions["203.0.113.50"] = persistedRev
				mu.Unlock()
			}
			setCookie := "sa_trip=blk; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Lax"
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(DecoyReply{
				Status:        http.StatusOK,
				Headers:       map[string]string{"content-type": "text/plain; charset=utf-8"},
				Body:          "DB_PASSWORD=fake_secret\n",
				SetCookie:     &setCookie,
				EscalateIP:    req.Passed,
				ClearPass:     req.Passed,
				BlockRevision: persistedRev,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer superagent.Close()

	client, store, cleanup := startTestCallout(t, superagent.URL, siteKey)
	defer cleanup()

	sendOne := func(req *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
		t.Helper()
		stream, err := client.Process(context.Background())
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		if err := stream.Send(req); err != nil {
			t.Fatalf("send: %v", err)
		}
		resp, err := stream.Recv()
		if err != nil {
			t.Fatalf("recv: %v", err)
		}
		_ = stream.CloseSend()
		return resp
	}

	// 1. Normal request passes through.
	resp := sendOne(makeReqHeaders("GET", "/hello", "app.example.com", "192.0.2.1", nil))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected CONTINUE for normal request, got immediate %v", resp.GetImmediateResponse().GetStatus())
	}

	// 2. Exact decoy (/.env) returns ImmediateResponse with Set-Cookie and records hit.
	resp = sendOne(makeReqHeaders("GET", "/.env", "app.example.com", "192.0.2.2", map[string]string{"user-agent": "scanner/1.0"}))
	imm := resp.GetImmediateResponse()
	if imm == nil || imm.GetStatus().GetCode() != 200 {
		t.Fatalf("expected immediate 200 for /.env, got %+v", resp)
	}
	if !strings.Contains(string(imm.GetBody()), "DB_PASSWORD=fake_secret") {
		t.Fatalf("unexpected decoy body: %q", string(imm.GetBody()))
	}
	if !strings.Contains(headerVal(imm.GetHeaders(), "set-cookie"), "sa_trip=blk") {
		t.Fatalf("expected sa_trip cookie, got %q", headerVal(imm.GetHeaders(), "set-cookie"))
	}
	if headerVal(imm.GetHeaders(), "cache-control") != "no-store" {
		t.Fatalf("expected cache-control: no-store on decoy")
	}

	sendWithOriginResp := func(req *extprocv3.ProcessingRequest, originStatus int, originContentType string) (*extprocv3.ProcessingResponse, *extprocv3.ProcessingResponse) {
		t.Helper()
		stream, err := client.Process(context.Background())
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		if err := stream.Send(req); err != nil {
			t.Fatalf("send req headers: %v", err)
		}
		rhResp, err := stream.Recv()
		if err != nil {
			t.Fatalf("recv req headers: %v", err)
		}
		if rhResp.GetImmediateResponse() != nil {
			_ = stream.CloseSend()
			return rhResp, nil
		}
		hdrs := []*corev3.HeaderValue{
			{Key: ":status", RawValue: []byte(strconv.Itoa(originStatus))},
		}
		if originContentType != "" {
			hdrs = append(hdrs, &corev3.HeaderValue{Key: "content-type", RawValue: []byte(originContentType)})
		}
		if err := stream.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: &corev3.HeaderMap{Headers: hdrs}},
			},
		}); err != nil {
			t.Fatalf("send resp headers: %v", err)
		}
		respHdrResp, err := stream.Recv()
		if err != nil {
			t.Fatalf("recv resp headers: %v", err)
		}
		_ = stream.CloseSend()
		return rhResp, respHdrResp
	}

	// 3. Evasion path (//%2eenv) checks origin first: preserves real 200, triggers decoy on 404.
	rh, respHdr := sendWithOriginResp(makeReqHeaders("GET", "//%2eenv", "app.example.com", "192.0.2.3", nil), 200, "text/html")
	if rh.GetImmediateResponse() != nil || respHdr.GetImmediateResponse() != nil {
		t.Fatalf("expected evasion path with real origin 200 to pass through")
	}
	rh, respHdr = sendWithOriginResp(makeReqHeaders("GET", "//%2eenv", "app.example.com", "192.0.2.3", nil), 404, "text/html")
	if rh.GetImmediateResponse() != nil {
		t.Fatalf("evasion path should wait for origin response before serving decoy")
	}
	if respHdr.GetImmediateResponse() == nil || respHdr.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected immediate 200 decoy on 404 for evasion path, got %+v", respHdr)
	}
	mu.Lock()
	if len(decoyHits) != 2 || !decoyHits[1].Evasion || decoyHits[1].DecoyID != "env" {
		t.Fatalf("expected second decoy hit to record evasion=true, got %+v", decoyHits)
	}
	mu.Unlock()

	// 3a. Leading double-slash targets with trailing slash or query (//.env/, //mcp/?x=1)
	// must not be parsed as scheme-relative URLs with Path="/".
	rh, respHdr = sendWithOriginResp(makeReqHeaders("GET", "//.env/", "app.example.com", "192.0.2.3", nil), 404, "text/html")
	if rh.GetImmediateResponse() != nil || respHdr.GetImmediateResponse() == nil || respHdr.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected //.env/ evasion path with 404 origin to serve decoy, got rh=%+v resp=%+v", rh, respHdr)
	}
	rh, respHdr = sendWithOriginResp(makeReqHeaders("GET", "//mcp/?x=1", "app.example.com", "192.0.2.3", nil), 404, "text/html")
	if rh.GetImmediateResponse() != nil || respHdr.GetImmediateResponse() == nil || respHdr.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected //mcp/?x=1 evasion path with 404 origin to serve decoy, got rh=%+v resp=%+v", rh, respHdr)
	}

	// 3b. Deeper prefix path checks origin first: real 200 passes through, 404 serves decoy.
	rh, respHdr = sendWithOriginResp(makeReqHeaders("GET", "/internal-admin/real", "app.example.com", "192.0.2.7", nil), 200, "text/html")
	if rh.GetImmediateResponse() != nil || respHdr.GetImmediateResponse() != nil {
		t.Fatalf("deeper prefix path with real 200 must pass through untouched")
	}
	rh, respHdr = sendWithOriginResp(makeReqHeaders("GET", "/internal-admin/missing", "app.example.com", "192.0.2.7", nil), 404, "text/html")
	if respHdr.GetImmediateResponse() == nil || respHdr.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("deeper prefix path with origin 404 should serve decoy, got %+v", respHdr)
	}

	// 3c. Non-GET API decoy (POST /mcp) checks origin first: JSON 404 passes through, HTML 404 and 405 serve decoy.
	rh, respHdr = sendWithOriginResp(makeReqHeaders("POST", "/mcp", "app.example.com", "192.0.2.8", nil), 404, "application/json")
	if rh.GetImmediateResponse() != nil || respHdr.GetImmediateResponse() != nil {
		t.Fatalf("POST /mcp with JSON 404 must be treated as real API")
	}
	rh, respHdr = sendWithOriginResp(makeReqHeaders("POST", "/mcp", "app.example.com", "192.0.2.8", nil), 405, "text/plain")
	if respHdr.GetImmediateResponse() == nil || respHdr.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("POST /mcp with 405 should serve decoy, got %+v", respHdr)
	}

	// 3d. Other hostname sharing the forwarding rule checks origin first.
	rh, respHdr = sendWithOriginResp(makeReqHeaders("GET", "/.env", "other.example.com", "192.0.2.9", nil), 200, "text/plain")
	if rh.GetImmediateResponse() != nil || respHdr.GetImmediateResponse() != nil {
		t.Fatalf("unprobed hostname with origin 200 must pass through")
	}
	rh, respHdr = sendWithOriginResp(makeReqHeaders("GET", "/.env", "other.example.com", "192.0.2.9", nil), 404, "text/html")
	if respHdr.GetImmediateResponse() == nil || respHdr.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("unprobed hostname with origin 404 should serve decoy, got %+v", respHdr)
	}

	// 4. Token-only decoy ignores requests without a decoy token, catches requests with one.
	resp = sendOne(makeReqHeaders("GET", "/api/internal/users", "app.example.com", "192.0.2.4", nil))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("token-only decoy should pass through without token")
	}
	fakeToken := "Bearer int_" + strings.Repeat("a", 38)
	resp = sendOne(makeReqHeaders("GET", "/api/internal/users", "app.example.com", "192.0.2.4", map[string]string{"authorization": fakeToken}))
	if resp.GetImmediateResponse() == nil || resp.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("token-only decoy should fire when token is presented")
	}

	// 5. Trip cookie blocks with 403 immediately, unless allowlisted, scanner-header, or unblocked.
	resp = sendOne(makeReqHeaders("GET", "/dashboard", "app.example.com", "192.0.2.2", map[string]string{"cookie": "sa_trip=blk"}))
	if resp.GetImmediateResponse() == nil || resp.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("expected 403 for sa_trip cookie, got %+v", resp)
	}
	// Scanner bypass passes through.
	resp = sendOne(makeReqHeaders("GET", "/dashboard", "app.example.com", "192.0.2.2", map[string]string{
		"cookie":                "sa_trip=blk",
		"x-superagent-scanner": scannerSecret,
	}))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected scanner header to bypass sa_trip block")
	}
	// Allowlisted IP passes through.
	resp = sendOne(makeReqHeaders("GET", "/dashboard", "app.example.com", "198.51.100.10", map[string]string{"cookie": "sa_trip=blk"}))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected allowlisted IP to bypass sa_trip block")
	}
	// Unblocked IP ignores sa_trip cookie.
	resp = sendOne(makeReqHeaders("GET", "/dashboard", "app.example.com", "203.0.113.99", map[string]string{"cookie": "sa_trip=blk"}))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected unblocked IP to ignore sa_trip cookie")
	}

	solveChallenge := func(bodyStr string, expectedBits int, expectedMaxAge int) string {
		t.Helper()
		if !strings.Contains(bodyStr, "Checking your browser") {
			t.Fatalf("expected JS challenge HTML, got %q", bodyStr)
		}
		if !strings.Contains(bodyStr, fmt.Sprintf(",b=%d,", expectedBits)) {
			t.Fatalf("expected %d-bit work in challenge HTML, got %q", expectedBits, bodyStr)
		}
		if !strings.Contains(bodyStr, fmt.Sprintf("Max-Age=%d;", expectedMaxAge)) {
			t.Fatalf("expected Max-Age=%d in challenge HTML, got %q", expectedMaxAge, bodyStr)
		}
		tokenMatch := regexp.MustCompile(`const t="([^"]+)"`).FindStringSubmatch(bodyStr)
		if len(tokenMatch) != 2 {
			t.Fatalf("could not extract challenge token from HTML")
		}
		token := tokenMatch[1]
		for n := 0; n < 5_000_000; n++ {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s.%d", token, n)))
			if hasLeadingZeroBits(sum, expectedBits) {
				return fmt.Sprintf("sa_pass=%s.%d", token, n)
			}
		}
		t.Fatalf("could not solve %d-bit PoW within iteration budget", expectedBits)
		return ""
	}

	// 6. Escalated IP receives stricter 18-bit / 15-minute challenge (shared-IP co-users can still pass).
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.51", nil))
	if resp.GetImmediateResponse() == nil || resp.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("expected 403 escalated challenge for escalated IP, got %+v", resp)
	}
	escPassCookie := solveChallenge(string(resp.GetImmediateResponse().GetBody()), escalatedPassWorkBits, escalatedPassTTLSeconds)
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.51", map[string]string{"cookie": escPassCookie}))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected solved 18-bit sa_pass cookie to allow shared-IP co-user through")
	}

	// Plain-probe IP receives 16-bit / 1-hour JS PoW challenge; solving it yields sa_pass that passes through.
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", nil))
	imm = resp.GetImmediateResponse()
	if imm == nil || imm.GetStatus().GetCode() != 403 {
		t.Fatalf("expected 403 JS challenge for listed IP, got %+v", resp)
	}
	passCookie := solveChallenge(string(imm.GetBody()), passWorkBits, passTTLSeconds)
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", map[string]string{"cookie": passCookie}))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected solved sa_pass cookie to allow listed IP through")
	}

	// 6b. Bumping the IP's block revision invalidates the previously solved sa_pass cookie.
	mu.Lock()
	cfg.BlockRevisions["203.0.113.50"] = 1766000200000
	mu.Unlock()
	store.Refresh(context.Background())
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", map[string]string{"cookie": passCookie}))
	if resp.GetImmediateResponse() == nil || !strings.Contains(string(resp.GetImmediateResponse().GetBody()), "Checking your browser") {
		t.Fatalf("expected old sa_pass to be rejected after block revision bump, got %+v", resp)
	}

	// Re-solve at the new revision, then hit a decoy (even with spoofed Sec-Fetch-Site: cross-site).
	passCookie2 := solveChallenge(string(resp.GetImmediateResponse().GetBody()), passWorkBits, passTTLSeconds)
	decoyAfterPass := sendOne(makeReqHeaders("GET", "/.env", "app.example.com", "203.0.113.50", map[string]string{
		"cookie":         passCookie2,
		"sec-fetch-site": "cross-site",
	}))
	if decoyAfterPass.GetImmediateResponse() == nil || decoyAfterPass.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected decoy response when hitting /.env with sa_pass, got %+v", decoyAfterPass)
	}
	mu.Lock()
	lastHit := decoyHits[len(decoyHits)-1]
	mu.Unlock()
	if !lastHit.Passed {
		t.Fatalf("expected Passed=true in DecoyRequest when request carried valid sa_pass")
	}
	// Very next request replaying passCookie2 is rejected with an escalated 18-bit / 15-minute challenge
	// signed with the server-persisted BlockRevision.
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", map[string]string{"cookie": passCookie2}))
	if resp.GetImmediateResponse() == nil || resp.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("expected immediate re-challenge after decoy hit with sa_pass, got %+v", resp)
	}
	coUserPass := solveChallenge(string(resp.GetImmediateResponse().GetBody()), escalatedPassWorkBits, escalatedPassTTLSeconds)
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", map[string]string{"cookie": coUserPass}))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected shared-IP co-user to pass escalated 18-bit check, got %+v", resp)
	}
	// After config refreshes with the same persisted revision, coUserPass must remain valid.
	store.Refresh(context.Background())
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", map[string]string{"cookie": coUserPass}))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected locally escalated sa_pass to stay valid after config refresh with persisted revision, got %+v", resp)
	}

	// 7. /robots.txt response body appending on 200 text/plain.
	stream, err := client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if err := stream.Send(makeReqHeaders("GET", "/robots.txt", "app.example.com", "192.0.2.5", nil)); err != nil {
		t.Fatalf("send req headers: %v", err)
	}
	rhResp, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv req headers: %v", err)
	}
	if headerVal(rhResp.GetRequestHeaders().GetResponse().GetHeaderMutation(), "accept-encoding") != "identity" {
		t.Fatalf("expected accept-encoding: identity for /robots.txt")
	}
	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("200")},
					{Key: "content-type", RawValue: []byte("text/plain; charset=utf-8")},
					{Key: "content-length", RawValue: []byte("23")},
				}},
			},
		},
	}); err != nil {
		t.Fatalf("send resp headers: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("recv resp headers: %v", err)
	}
	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{
				Body:        []byte("User-agent: *\nAllow: /\n"),
				EndOfStream: true,
			},
		},
	}); err != nil {
		t.Fatalf("send resp body: %v", err)
	}
	rbResp, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv resp body: %v", err)
	}
	_ = stream.CloseSend()
	mutated := string(rbResp.GetResponseBody().GetResponse().GetBodyMutation().GetBody())
	if !strings.Contains(mutated, "Allow: /") || !strings.Contains(mutated, "Disallow: /internal-admin") {
		t.Fatalf("expected appended robots.txt, got %q", mutated)
	}

	// 8. /llms.txt 404 from origin returns fallback file as 200.
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	_ = stream.Send(makeReqHeaders("GET", "/llms.txt", "app.example.com", "192.0.2.6", nil))
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("404")},
				}},
			},
		},
	})
	llmsResp, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv llms 404: %v", err)
	}
	_ = stream.CloseSend()
	if llmsResp.GetImmediateResponse() == nil || llmsResp.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected immediate 200 fallback for missing /llms.txt, got %+v", llmsResp)
	}
	if !strings.Contains(string(llmsResp.GetImmediateResponse().GetBody()), "/internal-admin") {
		t.Fatalf("expected agent lure content in /llms.txt fallback")
	}

	// 8b. Multi-chunk /robots.txt exceeding 500 KB preserves all bytes without truncation.
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	_ = stream.Send(makeReqHeaders("GET", "/robots.txt", "app.example.com", "192.0.2.10", nil))
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("200")},
					{Key: "content-type", RawValue: []byte("text/plain")},
				}},
			},
		},
	})
	_, _ = stream.Recv()
	chunk1 := strings.Repeat("A", 300_000)
	chunk2 := strings.Repeat("B", 250_000)
	chunk3 := strings.Repeat("C", 100_000)
	var reassembled strings.Builder
	for i, c := range []string{chunk1, chunk2, chunk3} {
		_ = stream.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseBody{
				ResponseBody: &extprocv3.HttpBody{
					Body:        []byte(c),
					EndOfStream: i == 2,
				},
			},
		})
		bResp, err := stream.Recv()
		if err != nil {
			t.Fatalf("recv overflow chunk %d: %v", i, err)
		}
		if mut := bResp.GetResponseBody().GetResponse().GetBodyMutation(); mut != nil {
			reassembled.Write(mut.GetBody())
		} else {
			// No mutation means Envoy forwards the original chunk unmodified.
			reassembled.WriteString(c)
		}
	}
	_ = stream.CloseSend()
	expectedLarge := chunk1 + chunk2 + chunk3
	if reassembled.String() != expectedLarge {
		t.Fatalf("overflowed /robots.txt truncated: got %d bytes, want %d bytes", reassembled.Len(), len(expectedLarge))
	}

	// 9. Spoofed X-Forwarded-For cannot bypass IP block when falling back to XFF:
	// GCP External ALB appends `<real_client_ip>, <lb_ip>`, so second-to-last wins.
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "", map[string]string{
		"x-forwarded-for": "198.51.100.10, 203.0.113.50, 136.81.166.198",
	}))
	if resp.GetImmediateResponse() == nil || resp.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("expected 403 challenge when real client IP is second-to-last in XFF despite spoofed allowlist IP first, got %+v", resp)
	}

	// 10. Billing counter excludes blocked, challenged, and decoy-served traffic,
	// while counting requests that actually pass through to the origin.
	before := store.requests.Load()
	// Blocked (sa_trip cookie) -> +0
	_ = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "192.0.2.99", map[string]string{"cookie": "sa_trip=blk"}))
	// Challenged (listed IP without sa_pass) -> +0
	_ = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", nil))
	// Direct decoy hit (/.env) -> +0
	_ = sendOne(makeReqHeaders("GET", "/.env", "app.example.com", "192.0.2.99", nil))
	// Origin-checked prefix decoy where origin returns 404 (decoy served) -> +0
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream (missing prefix): %v", err)
	}
	_ = stream.Send(makeReqHeaders("GET", "/internal-admin/missing", "app.example.com", "192.0.2.99", nil))
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("404")},
				}},
			},
		},
	})
	missingResp, err := stream.Recv()
	if err != nil || missingResp.GetImmediateResponse() == nil {
		t.Fatalf("expected decoy response on 404 prefix path, got %+v (err=%v)", missingResp, err)
	}
	_ = stream.CloseSend()
	if got := store.requests.Load(); got != before {
		t.Fatalf("blocked/challenged/decoy traffic must not increment request billing counter: before=%d after=%d", before, got)
	}

	// Origin-checked prefix path where origin returns 200 -> +1
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream (real prefix): %v", err)
	}
	_ = stream.Send(makeReqHeaders("GET", "/internal-admin/real", "app.example.com", "192.0.2.99", nil))
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("200")},
					{Key: "content-type", RawValue: []byte("text/html")},
				}},
			},
		},
	})
	_, _ = stream.Recv()
	_ = stream.CloseSend()
	// Normal origin request -> +1
	_ = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "192.0.2.99", nil))
	if got := store.requests.Load(); got != before+2 {
		t.Fatalf("expected +2 billable origin requests, before=%d after=%d", before, got)
	}

	// Refresh reports the monotonic billable request count to Superagent.
	store.Refresh(context.Background())
	mu.Lock()
	reported, err := strconv.Atoi(lastReportedRequests)
	mu.Unlock()
	if err != nil || int64(reported) != before+2 {
		t.Fatalf("expected reported requests=%d, got %q (err=%v)", before+2, lastReportedRequests, err)
	}

	// 11. HTTP /healthz endpoint answers 200 ok for container health probes.
	healthSrv := httptest.NewServer(newHealthMux())
	defer healthSrv.Close()
	hResp, err := http.Get(healthSrv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer hResp.Body.Close()
	hBody, _ := io.ReadAll(hResp.Body)
	if hResp.StatusCode != http.StatusOK || string(hBody) != "ok\n" {
		t.Fatalf("unexpected /healthz response: status=%d body=%q", hResp.StatusCode, string(hBody))
	}

	// 12. Prefix decoy boundary: /internal-admin (without trailing slash) must NOT
	// match sibling path /internal-adminXYZ.
	resp = sendOne(makeReqHeaders("GET", "/internal-adminXYZ", "app.example.com", "192.0.2.88", nil))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected sibling path /internal-adminXYZ to bypass prefix decoy /internal-admin, got %+v", resp)
	}

	// 13. Scanner header requires exact delimited token match (rejects substrings, accepts multi-token lists).
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", map[string]string{
		scannerHeader: "prefix" + cfg.ScannerSecret + "suffix",
	}))
	if resp.GetImmediateResponse() == nil || resp.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("expected substring scanner header to be rejected with 403 challenge, got %+v", resp)
	}
	resp = sendOne(makeReqHeaders("GET", "/pricing", "app.example.com", "203.0.113.50", map[string]string{
		scannerHeader: "other-secret, " + cfg.ScannerSecret + ", third-secret",
	}))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("expected comma/space-delimited scanner secret token to bypass challenge, got %+v", resp)
	}

	// 14. Origin-check header bypasses live decoys without billing and stamps x-superagent-origin-bypass: 1.
	beforeBypass := store.requests.Load()
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream (origin-check): %v", err)
	}
	_ = stream.Send(makeReqHeaders("GET", "/.env", "app.example.com", "192.0.2.88", map[string]string{
		originCheckHeader: store.originKey,
	}))
	bypassReqResp, err := stream.Recv()
	if err != nil || bypassReqResp.GetImmediateResponse() != nil {
		t.Fatalf("expected x-superagent-origin-check to bypass live /.env decoy, got %+v (err=%v)", bypassReqResp, err)
	}
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("200")},
				}},
			},
		},
	})
	bypassRespHdrs, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv origin-check resp headers: %v", err)
	}
	_ = stream.CloseSend()
	if headerVal(bypassRespHdrs.GetResponseHeaders().GetResponse().GetHeaderMutation(), originBypassHeader) != "1" {
		t.Fatalf("expected %s: 1 on bypassed origin-check response", originBypassHeader)
	}
	if store.requests.Load() != beforeBypass {
		t.Fatalf("origin-check probe must not increment billable requests: before=%d after=%d", beforeBypass, store.requests.Load())
	}

	// 15. Interactive POST /mcp (origin-first) buffers multi-chunk JSON-RPC body and forwards it on origin 405.
	mcpRPC := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream (POST /mcp): %v", err)
	}
	_ = stream.Send(makeReqHeaders("POST", "/mcp", "app.example.com", "192.0.2.20", map[string]string{
		"content-type":   "application/json; charset=utf-8",
		"origin":         "https://app.example.com",
		"sec-fetch-site": "same-origin",
	}))
	rhResp, err = stream.Recv()
	if err != nil || rhResp.GetImmediateResponse() != nil {
		t.Fatalf("expected CONTINUE for origin-first POST /mcp headers, got %+v (err=%v)", rhResp, err)
	}
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: []byte(mcpRPC[:20]), EndOfStream: false},
		},
	})
	if bResp, err := stream.Recv(); err != nil || bResp.GetImmediateResponse() != nil {
		t.Fatalf("expected BodyResponse CONTINUE for chunk 1, got %+v (err=%v)", bResp, err)
	}
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: []byte(mcpRPC[20:]), EndOfStream: true},
		},
	})
	if bResp, err := stream.Recv(); err != nil || bResp.GetImmediateResponse() != nil {
		t.Fatalf("expected BodyResponse CONTINUE for chunk 2, got %+v (err=%v)", bResp, err)
	}
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("405")},
					{Key: "content-type", RawValue: []byte("text/plain")},
				}},
			},
		},
	})
	mcpResp, err := stream.Recv()
	if err != nil || mcpResp.GetImmediateResponse() == nil || mcpResp.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected immediate 200 decoy for POST /mcp after 405, got %+v (err=%v)", mcpResp, err)
	}
	_ = stream.CloseSend()
	mu.Lock()
	lastHit = decoyHits[len(decoyHits)-1]
	mu.Unlock()
	if lastHit.DecoyID != "mcp_root" || lastHit.Body == nil || *lastHit.Body != mcpRPC {
		t.Fatalf("expected forwarded MCP body %q, got %+v", mcpRPC, lastHit)
	}
	if lastHit.ContentType == nil || *lastHit.ContentType != "application/json; charset=utf-8" ||
		lastHit.Origin == nil || *lastHit.Origin != "https://app.example.com" ||
		lastHit.SecFetchSite == nil || *lastHit.SecFetchSite != "same-origin" {
		t.Fatalf("expected CSRF metadata forwarded on POST /mcp, got %+v", lastHit)
	}

	// 16. Tokened POST /mcp serves decoy immediately upon RequestBody EndOfStream with body + auth.
	tokenedCall := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_secrets"}}`
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream (tokened POST /mcp): %v", err)
	}
	_ = stream.Send(makeReqHeaders("POST", "/mcp", "app.example.com", "192.0.2.21", map[string]string{
		"authorization": fakeToken,
		"content-type":  "application/json",
	}))
	rhResp, err = stream.Recv()
	if err != nil || rhResp.GetImmediateResponse() != nil {
		t.Fatalf("expected tokened POST /mcp to wait for RequestBody, got %+v (err=%v)", rhResp, err)
	}
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: []byte(tokenedCall), EndOfStream: true},
		},
	})
	tokResp, err := stream.Recv()
	if err != nil || tokResp.GetImmediateResponse() == nil || tokResp.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected immediate 200 decoy on tokened POST /mcp body completion, got %+v (err=%v)", tokResp, err)
	}
	_ = stream.CloseSend()
	mu.Lock()
	lastHit = decoyHits[len(decoyHits)-1]
	mu.Unlock()
	if lastHit.Body == nil || *lastHit.Body != tokenedCall || lastHit.Authorization == nil || *lastHit.Authorization != fakeToken {
		t.Fatalf("expected tokened POST /mcp to forward both body and authorization, got %+v", lastHit)
	}

	// 17. Cross-site text/plain POST /mcp must NOT capture or forward body (CSRF guard).
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream (CSRF POST /mcp): %v", err)
	}
	_ = stream.Send(makeReqHeaders("POST", "/mcp", "app.example.com", "192.0.2.22", map[string]string{
		"content-type":   "text/plain",
		"origin":         "https://evil.example",
		"sec-fetch-site": "cross-site",
	}))
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: []byte(tokenedCall), EndOfStream: true},
		},
	})
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("404")},
					{Key: "content-type", RawValue: []byte("text/html")},
				}},
			},
		},
	})
	csrfResp, err := stream.Recv()
	if err != nil || csrfResp.GetImmediateResponse() == nil {
		t.Fatalf("expected decoy response for cross-site POST /mcp, got %+v (err=%v)", csrfResp, err)
	}
	_ = stream.CloseSend()
	mu.Lock()
	lastHit = decoyHits[len(decoyHits)-1]
	mu.Unlock()
	if lastHit.Body != nil {
		t.Fatalf("cross-site text/plain POST /mcp must not forward body, got %q", *lastHit.Body)
	}
	if lastHit.Origin == nil || *lastHit.Origin != "https://evil.example" || lastHit.SecFetchSite == nil || *lastHit.SecFetchSite != "cross-site" {
		t.Fatalf("expected cross-site headers to still be reported, got %+v", lastHit)
	}

	// 18. Oversized (>8 KiB) POST /mcp body is dropped safely to nil.
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream (oversized POST /mcp): %v", err)
	}
	_ = stream.Send(makeReqHeaders("POST", "/mcp", "app.example.com", "192.0.2.23", map[string]string{
		"content-type": "application/json",
	}))
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: []byte(strings.Repeat("x", 9000)), EndOfStream: true},
		},
	})
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("405")},
				}},
			},
		},
	})
	_, _ = stream.Recv()
	_ = stream.CloseSend()
	mu.Lock()
	lastHit = decoyHits[len(decoyHits)-1]
	mu.Unlock()
	if lastHit.Body != nil {
		t.Fatalf("oversized POST /mcp body must be dropped to nil, got %d bytes", len(*lastHit.Body))
	}

	// 19. POST /graphql treats origin JSON 404 as real API and 405 as decoy with introspection body.
	gqlBody := `{"query":"{ __schema { types { name } } }"}`
	rh, respHdr = sendWithOriginResp(makeReqHeaders("POST", "/graphql", "app.example.com", "192.0.2.24", map[string]string{
		"content-type": "application/json",
	}), 404, "application/json")
	if rh.GetImmediateResponse() != nil || respHdr.GetImmediateResponse() != nil {
		t.Fatalf("POST /graphql with origin JSON 404 must pass through as real API")
	}
	stream, err = client.Process(context.Background())
	if err != nil {
		t.Fatalf("open stream (POST /graphql): %v", err)
	}
	_ = stream.Send(makeReqHeaders("POST", "/graphql", "app.example.com", "192.0.2.24", map[string]string{
		"content-type": "application/json",
	}))
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: []byte(gqlBody), EndOfStream: true},
		},
	})
	_, _ = stream.Recv()
	_ = stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":status", RawValue: []byte("405")},
				}},
			},
		},
	})
	gqlResp, err := stream.Recv()
	if err != nil || gqlResp.GetImmediateResponse() == nil || gqlResp.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected immediate 200 decoy for POST /graphql after 405, got %+v (err=%v)", gqlResp, err)
	}
	_ = stream.CloseSend()
	mu.Lock()
	lastHit = decoyHits[len(decoyHits)-1]
	mu.Unlock()
	if lastHit.DecoyID != "graphql" || lastHit.Body == nil || *lastHit.Body != gqlBody {
		t.Fatalf("expected forwarded GraphQL body %q, got %+v", gqlBody, lastHit)
	}

	// 20. debug_json forwards Authorization header for canary token detection.
	resp = sendOne(makeReqHeaders("GET", "/api/debug/config", "app.example.com", "192.0.2.25", map[string]string{
		"authorization": fakeToken,
	}))
	if resp.GetImmediateResponse() == nil || resp.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected immediate 200 decoy for debug_json, got %+v", resp)
	}
	mu.Lock()
	lastHit = decoyHits[len(decoyHits)-1]
	mu.Unlock()
	if lastHit.DecoyID != "debug_json" || lastHit.Authorization == nil || *lastHit.Authorization != fakeToken {
		t.Fatalf("expected debug_json to forward Authorization header, got %+v", lastHit)
	}

	// 21. admin_login POST never captures or forwards body.
	resp = sendOne(makeReqHeaders("POST", "/internal-admin", "app.example.com", "192.0.2.26", map[string]string{
		"content-type": "application/json",
	}))
	if resp.GetImmediateResponse() == nil || resp.GetImmediateResponse().GetStatus().GetCode() != 200 {
		t.Fatalf("expected immediate 200 decoy on admin_login root POST without waiting for body, got %+v", resp)
	}
	mu.Lock()
	lastHit = decoyHits[len(decoyHits)-1]
	mu.Unlock()
	if lastHit.Body != nil {
		t.Fatalf("admin_login POST must never forward body, got %+v", lastHit)
	}
}
