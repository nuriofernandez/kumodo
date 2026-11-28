package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

// publicIPURL returns the caller's IP as plain text.
const publicIPURL = "https://ipinfo.io/ip"

// lookupPublicIP asks ipinfo.io for this machine's public IPv4.
func lookupPublicIP(ctx context.Context) (string, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	hc := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			// Force IPv4: forwards are mostly used over IPv4 and an IPv6
			// answer would be confusing next to a port number.
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp4", addr)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, publicIPURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "kumodo")
	req.Header.Set("Accept", "text/plain")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New(resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(strings.TrimSpace(string(body))).To4()
	if ip == nil {
		return "", fmt.Errorf("unexpected answer %q", strings.TrimSpace(string(body)))
	}
	return ip.String(), nil
}

// publicIPLoop detects the public IP at startup and refreshes it periodically
// (in case the provider changes it), retrying sooner after failures.
func (s *Server) publicIPLoop(ctx context.Context, every time.Duration) {
	for {
		ip, err := lookupPublicIP(ctx)
		wait := every
		s.amu.Lock()
		if err != nil {
			wait = time.Minute
			if s.detectedIP == "" {
				log.Printf("public IP lookup failed (retrying in %s): %v", wait, err)
			}
		} else if ip != s.detectedIP {
			log.Printf("public IP: %s", ip)
			s.detectedIP = ip
		}
		s.amu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
