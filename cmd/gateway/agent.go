package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"wgforward/internal/shared"
)

var errNoEndpoint = errors.New("404 not found")

// errAgentTooOld means the agent runs an older wgf-home: users may update one
// machine before the other.
var errAgentTooOld = errors.New("the home agent is too old for VPN access: update wgf-home")
var errAgentTooOldDNS = errors.New("the home agent is too old for Local DNS: update wgf-home")

// agentError is a non-200 answer from the agent. A 404 is errNoEndpoint: the
// agent is older than the endpoint.
type agentError struct {
	msg    string
	status int
	body   string
}

func (e *agentError) Error() string { return e.msg + ": " + e.body }
func (e *agentError) Is(target error) bool {
	return target == errNoEndpoint && e.status == http.StatusNotFound
}

// AgentClient talks to the home agent's API over WireGuard.
type AgentClient struct {
	base  string
	token string
	hc    *http.Client
}

func NewAgentClient(base, token string) *AgentClient {
	// Callers set tighter per-request contexts; this is only a backstop
	// (full port scans can take over a minute).
	return &AgentClient{base: strings.TrimRight(base, "/"), token: token, hc: &http.Client{Timeout: 2 * time.Minute}}
}

func (a *AgentClient) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &agentError{
			msg:    fmt.Sprintf("agent %s %s: %s", method, path, resp.Status),
			status: resp.StatusCode,
			body:   strings.TrimSpace(string(msg)),
		}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (a *AgentClient) PutRoutes(ctx context.Context, routes []shared.Route) (*shared.AgentStatus, error) {
	if routes == nil {
		routes = []shared.Route{}
	}
	var st shared.AgentStatus
	return &st, a.do(ctx, http.MethodPut, "/api/routes", routes, &st)
}

func (a *AgentClient) Devices(ctx context.Context, scan bool) ([]shared.Device, error) {
	path := "/api/devices"
	if scan {
		path += "?scan=1"
	}
	var d []shared.Device
	return d, a.do(ctx, http.MethodGet, path, nil, &d)
}

func (a *AgentClient) Probe(ctx context.Context, req shared.ProbeRequest) (*shared.ProbeResult, error) {
	var res shared.ProbeResult
	return &res, a.do(ctx, http.MethodPost, "/api/probe", req, &res)
}

func (a *AgentClient) ScanPorts(ctx context.Context, req shared.PortScanRequest) (*shared.Device, error) {
	var d shared.Device
	return &d, a.do(ctx, http.MethodPost, "/api/portscan", req, &d)
}

func (a *AgentClient) PutLANAccess(ctx context.Context, ips []string) (*shared.LANAccessStatus, error) {
	var st shared.LANAccessStatus
	err := a.do(ctx, http.MethodPut, "/api/lan-access", ips, &st)
	if errors.Is(err, errNoEndpoint) {
		return nil, errAgentTooOld
	}
	return &st, err
}

// DNS calls pass JSON through untouched: the agent owns the dnsmasq format.

func (a *AgentClient) DNS(ctx context.Context) (json.RawMessage, error) {
	return a.dnsCall(ctx, http.MethodGet, "/api/dns", nil)
}

func (a *AgentClient) PutDNS(ctx context.Context, file string, body json.RawMessage) (json.RawMessage, error) {
	return a.dnsCall(ctx, http.MethodPut, "/api/dns/"+url.PathEscape(file), body)
}

func (a *AgentClient) DeleteDNS(ctx context.Context, file, hash string) error {
	_, err := a.dnsCall(ctx, http.MethodDelete, "/api/dns/"+url.PathEscape(file)+"?hash="+url.QueryEscape(hash), nil)
	return err
}

func (a *AgentClient) dnsCall(ctx context.Context, method, path string, in any) (json.RawMessage, error) {
	var out json.RawMessage
	err := a.do(ctx, method, path, in, &out)
	if errors.Is(err, errNoEndpoint) {
		return nil, errAgentTooOldDNS
	}
	return out, err
}
