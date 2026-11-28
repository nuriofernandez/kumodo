package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"wgforward/internal/shared"
)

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
		return fmt.Errorf("agent %s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(msg)))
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
