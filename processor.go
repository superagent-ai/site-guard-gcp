package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/structpb"
)

// Processor implements Envoy's ExternalProcessor gRPC service for GCP Service
// Extensions Traffic Extensions.
type Processor struct {
	extprocv3.UnimplementedExternalProcessorServer
	store  *ConfigStore
	logger *slog.Logger
}

func NewProcessor(store *ConfigStore, logger *slog.Logger) *Processor {
	return &Processor{store: store, logger: logger}
}

type pendingDecoyCheck struct {
	decoy           *Decoy
	payload         DecoyRequest
	clientAddr      netip.Addr
	hasIP           bool
	captureBody     bool
	immediateOnBody bool
}

type streamState struct {
	method                string
	pathname              string
	lureFile              string // "robots" | "llms" | ""
	cfg                   *SiteConfig
	pendingDecoy          *pendingDecoyCheck
	originBypass          bool
	appendMode            bool
	requestBodyBuffer     bytes.Buffer
	requestBodyOverflowed bool
	responseBuffer        bytes.Buffer
	overflowed            bool
}

func (p *Processor) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	ctx := stream.Context()
	var state streamState

	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}

		var resp *extprocv3.ProcessingResponse
		switch r := req.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			resp = p.handleRequestHeaders(stream, req, r.RequestHeaders, &state)
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			resp = p.handleResponseHeaders(stream, r.ResponseHeaders, &state)
		case *extprocv3.ProcessingRequest_ResponseBody:
			resp = p.handleResponseBody(r.ResponseBody, &state)
		case *extprocv3.ProcessingRequest_RequestBody:
			resp = p.handleRequestBody(stream, r.RequestBody, &state)
		default:
			resp = &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_RequestHeaders{
					RequestHeaders: &extprocv3.HeadersResponse{},
				},
			}
		}

		if err := stream.Send(resp); err != nil {
			return err
		}
		// After sending an ImmediateResponse, Envoy closes the stream.
		if resp.GetImmediateResponse() != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func headerMap(hm *corev3.HeaderMap) map[string]string {
	out := make(map[string]string)
	if hm == nil {
		return out
	}
	for _, hv := range hm.GetHeaders() {
		key := strings.ToLower(hv.GetKey())
		val := hv.GetValue()
		if len(hv.GetRawValue()) > 0 {
			val = string(hv.GetRawValue())
		}
		if prev, exists := out[key]; exists && key == "cookie" {
			out[key] = prev + "; " + val
		} else if prev, exists := out[key]; exists && key == scannerHeader {
			out[key] = prev + "," + val
		} else if !exists {
			out[key] = val
		}
	}
	return out
}

func extractAttributes(attrs map[string]*structpb.Struct) map[string]string {
	out := make(map[string]string)
	for _, st := range attrs {
		if st == nil {
			continue
		}
		for k, v := range st.GetFields() {
			if sv := v.GetStringValue(); sv != "" {
				out[k] = sv
			}
		}
	}
	return out
}

func makeHeader(key, value string, appendIfExists bool) *corev3.HeaderValueOption {
	action := corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD
	if appendIfExists {
		action = corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD
	}
	return &corev3.HeaderValueOption{
		Header: &corev3.HeaderValue{
			Key:      strings.ToLower(key),
			RawValue: []byte(value),
		},
		AppendAction: action,
	}
}

func immediateResponse(status int, headers []*corev3.HeaderValueOption, body []byte, method string) *extprocv3.ProcessingResponse {
	if strings.EqualFold(method, http.MethodHead) {
		body = nil
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				Status: &typev3.HttpStatus{
					Code: typev3.StatusCode(status),
				},
				Headers: &extprocv3.HeaderMutation{
					SetHeaders: headers,
				},
				Body: body,
			},
		},
	}
}

func continueRequestHeaders(mutation *extprocv3.HeaderMutation) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					Status:         extprocv3.CommonResponse_CONTINUE,
					HeaderMutation: mutation,
				},
			},
		},
	}
}

func requestPathname(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	// HTTP/2 :path is an origin-form request target (e.g. "/.env?x=1" or
	// "//.env/"). Avoid url.Parse here because it treats leading "//" as a
	// scheme-relative authority and unescapes percent-encoding needed to detect
	// evasion paths.
	if strings.HasPrefix(rawPath, "/") {
		path := rawPath
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		if path == "" {
			return "/"
		}
		return path
	}
	if parsedURL, err := url.Parse(rawPath); err == nil && parsedURL.Path != "" {
		return parsedURL.Path
	}
	return rawPath
}

func (p *Processor) handleRequestHeaders(
	stream extprocv3.ExternalProcessor_ProcessServer,
	req *extprocv3.ProcessingRequest,
	rh *extprocv3.HttpHeaders,
	state *streamState,
) *extprocv3.ProcessingResponse {
	cfg := p.store.Current()
	if cfg == nil || !cfg.Enabled {
		return continueRequestHeaders(nil)
	}

	headers := headerMap(rh.GetHeaders())
	if constantTimeEqual(headers[originCheckHeader], p.store.originKey) {
		state.originBypass = true
		return continueRequestHeaders(nil)
	}
	attrs := extractAttributes(req.GetAttributes())

	method := headers[":method"]
	if method == "" {
		method = http.MethodGet
	}
	rawPath := headers[":path"]
	if rawPath == "" {
		rawPath = "/"
	}
	authority := headers[":authority"]
	if authority == "" {
		authority = headers["host"]
	}
	if authority == "" {
		authority = cfg.Hostname
	}
	scheme := headers[":scheme"]
	if scheme == "" {
		scheme = "https"
	}

	pathname := requestPathname(rawPath)

	state.method = method
	state.pathname = pathname
	state.cfg = cfg

	// Resolve client IP: prefer GCP forwarded source.ip attribute. When falling
	// back to X-Forwarded-For on a GCP External ALB, Google appends
	// `<client_ip>, <lb_ip>` to the end, so the second-to-last entry is the
	// unspoofable client IP.
	clientIPRaw := attrs["source.ip"]
	if clientIPRaw == "" {
		if xff := headers["x-forwarded-for"]; xff != "" {
			parts := strings.Split(xff, ",")
			if len(parts) >= 2 {
				clientIPRaw = strings.TrimSpace(parts[len(parts)-2])
			} else {
				clientIPRaw = strings.TrimSpace(parts[0])
			}
		}
	}
	clientAddr, hasIP := parseClientIP(clientIPRaw)
	clientIP := ""
	if hasIP {
		clientIP = clientAddr.String()
	}

	scanner := hasScannerSecret(headers[scannerHeader], cfg.ScannerSecret)
	_, allowlisted := matchIPEntry(clientAddr, hasIP, cfg.parsedAllowlist)
	sanctioned := scanner || allowlisted
	cookieHeader := headers["cookie"]
	trip := extractTripCookie(cookieHeader)
	passedChallenge := false

	if cfg.Mode == "enforce" && !sanctioned {
		_, unblocked := matchIPEntry(clientAddr, hasIP, cfg.parsedUnblocked)
		if trip != "" && !unblocked {
			return immediateResponse(
				http.StatusForbidden,
				[]*corev3.HeaderValueOption{
					makeHeader("content-type", "text/plain; charset=utf-8", false),
					makeHeader("cache-control", "no-store", false),
				},
				[]byte("Access denied.\n"),
				method,
			)
		}
		if !unblocked {
			local, hasLocal := p.store.LocalEscalation(clientAddr, hasIP)
			entry, blocked := matchIPEntry(clientAddr, hasIP, cfg.parsedBlocked)
			if !blocked && hasLocal && local.escalated && hasIP {
				entry = visitorEntryString(clientAddr)
				blocked = true
			}
			if blocked {
				var configRev int64
				if _, inConfig := matchIPEntry(clientAddr, hasIP, cfg.parsedBlocked); inConfig {
					configRev = blockRevision(cfg, entry)
				}
				rev := max(configRev, local.rev)
				_, inEscalated := matchIPEntry(clientAddr, hasIP, cfg.parsedEscalated)
				isEscalated := (hasLocal && local.escalated) || inEscalated
				bits := validWorkBits(cfg.PassWorkBits, passWorkBits)
				ttl := int64(passTTLSeconds)
				if isEscalated {
					bits = validWorkBits(cfg.EscalatedPassWorkBit, escalatedPassWorkBits)
					ttl = int64(escalatedPassTTLSeconds)
				}
				if !p.store.hasValidPassCookie(cookieHeader, entry, rev, bits, ttl) {
					html, csp := p.store.buildChallengeHTML(entry, rev, bits, ttl)
					return immediateResponse(
						http.StatusForbidden,
						[]*corev3.HeaderValueOption{
							makeHeader("content-type", "text/html; charset=utf-8", false),
							makeHeader("cache-control", "no-store", false),
							makeHeader("x-robots-tag", "noindex", false),
							makeHeader("content-security-policy", csp, false),
						},
						[]byte(html),
						method,
					)
				}
				passedChallenge = true
			}
		}
	}

	// Only count requests that pass through to the origin (including
	// /robots.txt and /llms.txt); traffic Site Guard blocks, challenges, or
	// answers with a decoy is never billed.
	//
	// For /robots.txt and /llms.txt (Chain 1), ask origin for uncompressed text
	// so RESPONSE_BODY can cleanly append lures.
	if (method == http.MethodGet || method == http.MethodHead) &&
		pathname == "/robots.txt" && cfg.Robots != nil && *cfg.Robots != "" {
		p.store.IncRequests()
		state.lureFile = "robots"
		return continueRequestHeaders(&extprocv3.HeaderMutation{
			SetHeaders: []*corev3.HeaderValueOption{
				makeHeader("accept-encoding", "identity", false),
			},
		})
	}
	if (method == http.MethodGet || method == http.MethodHead) &&
		pathname == "/llms.txt" && cfg.AgentLures != nil && cfg.AgentLures.LLMS != "" {
		p.store.IncRequests()
		state.lureFile = "llms"
		return continueRequestHeaders(&extprocv3.HeaderMutation{
			SetHeaders: []*corev3.HeaderValueOption{
				makeHeader("accept-encoding", "identity", false),
			},
		})
	}

	exact := matchDecoyExact(cfg.Decoys, pathname)
	decoy := exact
	if decoy == nil {
		decoy = matchDecoyEvasion(cfg.Decoys, pathname)
	}
	if decoy == nil {
		p.store.IncRequests()
		return continueRequestHeaders(nil)
	}
	evasion := exact == nil
	authHeader := headers["authorization"]
	tokened := carriesDecoyToken(decoy, authHeader)
	if decoy.TokenOnly && !tokened {
		p.store.IncRequests()
		return continueRequestHeaders(nil)
	}

	fullURL := scheme + "://" + authority + rawPath
	var ipPtr, countryPtr, uaPtr, authPtr, tripPtr, ctPtr, originPtr, sfsPtr *string
	if clientIP != "" {
		ipPtr = &clientIP
	}
	if c := attrs["source.client_region"]; c != "" {
		countryPtr = &c
	}
	if ua := headers["user-agent"]; ua != "" {
		uaPtr = &ua
	}
	if isTokenResponse(decoy.Response) && authHeader != "" {
		authPtr = &authHeader
	}
	if trip != "" {
		tripPtr = &trip
	}
	contentType := headers["content-type"]
	if contentType != "" {
		ctPtr = &contentType
	}
	originHeader := headers["origin"]
	if originHeader != "" {
		originPtr = &originHeader
	}
	secFetchSite := headers["sec-fetch-site"]
	if secFetchSite != "" {
		sfsPtr = &secFetchSite
	}

	payload := DecoyRequest{
		DecoyID:       decoy.ID,
		Evasion:       evasion,
		Method:        method,
		URL:           fullURL,
		ClientIP:      ipPtr,
		Country:       countryPtr,
		UserAgent:     uaPtr,
		Authorization: authPtr,
		ContentType:   ctPtr,
		Origin:        originPtr,
		SecFetchSite:  sfsPtr,
		Trip:          tripPtr,
		Passed:        passedChallenge,
		Scanner:       scanner,
	}

	captureBody := shouldCaptureDecoyBody(decoy, method, authority, contentType, originHeader, secFetchSite) &&
		!rh.GetEndOfStream()
	if captureBody {
		if clRaw := headers["content-length"]; clRaw != "" {
			if cl, err := strconv.ParseInt(strings.TrimSpace(clRaw), 10, 64); err == nil && cl > maxForwardedBodyBytes {
				captureBody = false
			}
		}
	}

	// Only decoy roots on the configured hostname (and GET/HEAD for API decoys)
	// were probed as free at deploy time. For deeper prefix paths, evasion
	// variants, non-GET/HEAD API decoys, or other hostnames sharing the
	// forwarding rule, let the origin respond first and serve a decoy in
	// RESPONSE_HEADERS only if the origin has nothing there.
	unchecked := cfg.Hostname != "" && !hostMatchesSite(authority, cfg.Hostname)
	checkOrigin := !tokened &&
		(evasion ||
			unchecked ||
			(isOriginFirst(decoy.Response) && method != http.MethodGet && method != http.MethodHead) ||
			(decoy.Match == "prefix" && !isDecoyRoot(decoy, pathname)))
	if checkOrigin || captureBody {
		state.pendingDecoy = &pendingDecoyCheck{
			decoy:           decoy,
			payload:         payload,
			clientAddr:      clientAddr,
			hasIP:           hasIP,
			captureBody:     captureBody,
			immediateOnBody: !checkOrigin && captureBody,
		}
		return continueRequestHeaders(nil)
	}

	if resp := p.serveDecoy(stream.Context(), decoy, payload, clientAddr, hasIP, method); resp != nil {
		return resp
	}
	p.store.IncRequests()
	return continueRequestHeaders(nil)
}

func (p *Processor) handleRequestBody(
	stream extprocv3.ExternalProcessor_ProcessServer,
	rb *extprocv3.HttpBody,
	state *streamState,
) *extprocv3.ProcessingResponse {
	pending := state.pendingDecoy
	if pending == nil || !pending.captureBody {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestBody{
				RequestBody: &extprocv3.BodyResponse{},
			},
		}
	}

	chunk := rb.GetBody()
	if !state.requestBodyOverflowed {
		if state.requestBodyBuffer.Len()+len(chunk) > maxForwardedBodyBytes {
			state.requestBodyOverflowed = true
			state.requestBodyBuffer.Reset()
		} else if len(chunk) > 0 {
			state.requestBodyBuffer.Write(chunk)
		}
	}

	if pending.immediateOnBody && (rb.GetEndOfStream() || state.requestBodyOverflowed) {
		if !state.requestBodyOverflowed && state.requestBodyBuffer.Len() > 0 {
			bodyStr := state.requestBodyBuffer.String()
			pending.payload.Body = &bodyStr
		}
		state.requestBodyBuffer.Reset()
		state.pendingDecoy = nil
		if resp := p.serveDecoy(stream.Context(), pending.decoy, pending.payload, pending.clientAddr, pending.hasIP, state.method); resp != nil {
			return resp
		}
		p.store.IncRequests()
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestBody{
				RequestBody: &extprocv3.BodyResponse{},
			},
		}
	}

	if rb.GetEndOfStream() {
		if !state.requestBodyOverflowed && state.requestBodyBuffer.Len() > 0 {
			bodyStr := state.requestBodyBuffer.String()
			pending.payload.Body = &bodyStr
		}
		state.requestBodyBuffer.Reset()
		pending.captureBody = false
	}

	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestBody{
			RequestBody: &extprocv3.BodyResponse{},
		},
	}
}

func (p *Processor) serveDecoy(
	ctx context.Context,
	decoy *Decoy,
	payload DecoyRequest,
	clientAddr netip.Addr,
	hasIP bool,
	method string,
) *extprocv3.ProcessingResponse {
	reply, err := p.store.FetchDecoy(ctx, payload)
	if err != nil {
		p.logger.Warn("decoy fetch failed; failing open", "decoy_id", decoy.ID, "error", err)
		return nil
	}
	if (reply.EscalateIP || reply.BlockRevision > 0) && hasIP {
		p.store.RecordLocalEscalation(clientAddr, hasIP, reply.BlockRevision, reply.EscalateIP)
	}

	status := reply.Status
	if status == 0 {
		status = http.StatusOK
	}
	respHeaders := make([]*corev3.HeaderValueOption, 0, len(reply.Headers)+3)
	hasCacheControl := false
	for k, v := range reply.Headers {
		if strings.EqualFold(k, "cache-control") {
			hasCacheControl = true
		}
		respHeaders = append(respHeaders, makeHeader(k, v, false))
	}
	if !hasCacheControl {
		respHeaders = append(respHeaders, makeHeader("cache-control", "no-store", false))
	}
	if reply.SetCookie != nil && *reply.SetCookie != "" {
		respHeaders = append(respHeaders, makeHeader("set-cookie", *reply.SetCookie, true))
	}
	if reply.ClearPass || (reply.EscalateIP && payload.Passed) {
		respHeaders = append(respHeaders, makeHeader("set-cookie", passClearCookie, true))
	}
	return immediateResponse(status, respHeaders, []byte(reply.Body), method)
}

func (p *Processor) handleResponseHeaders(
	stream extprocv3.ExternalProcessor_ProcessServer,
	rh *extprocv3.HttpHeaders,
	state *streamState,
) *extprocv3.ProcessingResponse {
	if state.originBypass {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{
						Status: extprocv3.CommonResponse_CONTINUE,
						HeaderMutation: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								makeHeader(originBypassHeader, "1", false),
							},
						},
					},
				},
			},
		}
	}
	if state.pendingDecoy != nil {
		headers := headerMap(rh.GetHeaders())
		statusCode, _ := strconv.Atoi(headers[":status"])
		contentType := headers["content-type"]
		pending := state.pendingDecoy
		state.pendingDecoy = nil
		if pending.immediateOnBody || originHasNothing(statusCode, contentType, pending.decoy) {
			if resp := p.serveDecoy(stream.Context(), pending.decoy, pending.payload, pending.clientAddr, pending.hasIP, state.method); resp != nil {
				return resp
			}
		}
		p.store.IncRequests()
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{},
			},
		}
	}

	if state.lureFile == "" || state.cfg == nil {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{},
			},
		}
	}

	headers := headerMap(rh.GetHeaders())
	statusCode, _ := strconv.Atoi(headers[":status"])
	contentType := strings.ToLower(headers["content-type"])

	if statusCode == http.StatusNotFound {
		var fallback string
		if state.lureFile == "robots" && state.cfg.Robots != nil {
			fallback = "User-agent: *\nAllow: /\n" + *state.cfg.Robots
		} else if state.lureFile == "llms" && state.cfg.AgentLures != nil {
			fallback = state.cfg.AgentLures.LLMSFile
		}
		if fallback != "" {
			return immediateResponse(
				http.StatusOK,
				[]*corev3.HeaderValueOption{
					makeHeader("content-type", "text/plain; charset=utf-8", false),
					makeHeader("cache-control", "no-store", false),
				},
				[]byte(fallback),
				state.method,
			)
		}
	}

	canAppend := false
	if statusCode == http.StatusOK && headers["content-encoding"] == "" {
		if state.lureFile == "robots" && strings.HasPrefix(contentType, "text/plain") {
			canAppend = true
		} else if state.lureFile == "llms" &&
			(strings.HasPrefix(contentType, "text/plain") || strings.HasPrefix(contentType, "text/markdown")) {
			canAppend = true
		}
	}
	if !canAppend {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{},
			},
		}
	}

	state.appendMode = true
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ResponseHeaders{
			ResponseHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					Status: extprocv3.CommonResponse_CONTINUE,
					HeaderMutation: &extprocv3.HeaderMutation{
						RemoveHeaders: []string{"content-length", "etag"},
						SetHeaders: []*corev3.HeaderValueOption{
							makeHeader("cache-control", "no-store", false),
						},
					},
				},
			},
		},
	}
}

func (p *Processor) handleResponseBody(
	rb *extprocv3.HttpBody,
	state *streamState,
) *extprocv3.ProcessingResponse {
	if !state.appendMode || state.cfg == nil {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseBody{
				ResponseBody: &extprocv3.BodyResponse{},
			},
		}
	}

	// Already switched to pass-through on an earlier chunk: forward remaining
	// chunks unmodified.
	if state.overflowed {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseBody{
				ResponseBody: &extprocv3.BodyResponse{},
			},
		}
	}

	chunk := rb.GetBody()
	if state.responseBuffer.Len()+len(chunk) > maxAppendBodyLen {
		state.overflowed = true
		flushed := make([]byte, state.responseBuffer.Len()+len(chunk))
		n := copy(flushed, state.responseBuffer.Bytes())
		copy(flushed[n:], chunk)
		state.responseBuffer.Reset()
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseBody{
				ResponseBody: &extprocv3.BodyResponse{
					Response: &extprocv3.CommonResponse{
						BodyMutation: &extprocv3.BodyMutation{
							Mutation: &extprocv3.BodyMutation_Body{Body: flushed},
						},
					},
				},
			},
		}
	}
	state.responseBuffer.Write(chunk)

	if !rb.GetEndOfStream() {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseBody{
				ResponseBody: &extprocv3.BodyResponse{
					Response: &extprocv3.CommonResponse{
						BodyMutation: &extprocv3.BodyMutation{
							Mutation: &extprocv3.BodyMutation_Body{Body: nil},
						},
					},
				},
			},
		}
	}

	var addition string
	if state.lureFile == "robots" && state.cfg.Robots != nil {
		addition = *state.cfg.Robots
	} else if state.lureFile == "llms" && state.cfg.AgentLures != nil {
		addition = "\n" + state.cfg.AgentLures.LLMS
	}
	trimmed := bytes.TrimRight(state.responseBuffer.Bytes(), " \t\r\n")
	combined := append(append(trimmed, '\n'), []byte(addition)...)

	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ResponseBody{
			ResponseBody: &extprocv3.BodyResponse{
				Response: &extprocv3.CommonResponse{
					HeaderMutation: &extprocv3.HeaderMutation{
						SetHeaders: []*corev3.HeaderValueOption{
							makeHeader("content-length", strconv.Itoa(len(combined)), false),
						},
					},
					BodyMutation: &extprocv3.BodyMutation{
						Mutation: &extprocv3.BodyMutation_Body{Body: combined},
					},
				},
			},
		},
	}
}
