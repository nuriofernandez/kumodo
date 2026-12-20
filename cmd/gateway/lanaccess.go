package main

import (
	"context"
	"log"
	"net/http"
)

// syncLANAccess pushes the full list of LAN access IPs to the agent. A
// failure here leaves the agent online: forwards still work.
func (s *Server) syncLANAccess(ctx context.Context) {
	st, err := s.agent.PutLANAccess(ctx, s.store.LANAccess())
	s.amu.Lock()
	defer s.amu.Unlock()
	if err != nil {
		if err.Error() != s.lanErr {
			log.Printf("lan access sync failed: %v", err)
		}
		s.lanStatus, s.lanErr = nil, err.Error()
		return
	}
	s.lanStatus, s.lanErr = st, ""
}

func (s *Server) handleLANAccess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.store.SetLANAccess(r.PathValue("ip"), req.Enabled); err != nil {
		storeErr(w, err)
		return
	}
	s.triggerSync()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
