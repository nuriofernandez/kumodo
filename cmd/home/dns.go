package main

import (
	"encoding/json"
	"errors"
	"net/http"

	"wgforward/internal/dnsmasq"
)

func (a *agent) handleDNS(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, a.dns.Status())
}

func (a *agent) handleDNSPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hash    string          `json:"hash"`
		Entries []dnsmasq.Entry `json:"entries"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f, err := a.dns.Put(r.PathValue("file"), req.Hash, req.Entries)
	if err != nil {
		dnsErr(w, err)
		return
	}
	writeJSON(w, f)
}

func (a *agent) handleDNSDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.dns.Delete(r.PathValue("file"), r.URL.Query().Get("hash")); err != nil {
		dnsErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// dnsErr never answers 404: the gateway server reads a 404 as an agent too old for Local DNS.
func dnsErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, dnsmasq.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, dnsmasq.ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
