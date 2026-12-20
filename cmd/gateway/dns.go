package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// The Local DNS tab is a pass-through to the agent, which owns the dnsmasq
// files; the gateway server stores nothing about them.

func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	st, err := s.agent.DNS(ctx)
	if errors.Is(err, errAgentTooOldDNS) {
		writeJSON(w, http.StatusOK, map[string]any{"available": false, "error": err.Error(), "files": []any{}})
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleDNSPut(w http.ResponseWriter, r *http.Request) {
	// Not decode(): a file may be as big as the agent allows (1 MiB), well
	// past the portal's usual 64 KiB body limit.
	if r.Header.Get("Content-Type") != "application/json" {
		writeErr(w, http.StatusUnsupportedMediaType, "expected application/json")
		return
	}
	var body json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	f, err := s.agent.PutDNS(ctx, r.PathValue("file"), body)
	if err != nil {
		dnsAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleDNSDelete(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.agent.DeleteDNS(ctx, r.PathValue("file"), r.URL.Query().Get("hash")); err != nil {
		dnsAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// dnsAgentErr passes the agent's validation and conflict messages through as
// they are (they are written for the user); anything else is a 502.
func dnsAgentErr(w http.ResponseWriter, err error) {
	var ae *agentError
	if errors.As(err, &ae) && (ae.status == http.StatusBadRequest || ae.status == http.StatusConflict) {
		writeErr(w, ae.status, ae.body)
		return
	}
	writeErr(w, http.StatusBadGateway, err.Error())
}
