package discovery

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"
)

// CommonPorts are probed on every online device after each LAN sweep.
// Self-hosting favourites are included so typical services show up without a
// full scan.
var CommonPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 88, 110, 139, 143, 443, 445, 548, 554, 631, 853,
	873, 1194, 1433, 1883, 2049, 2375, 2376, 3000, 3001, 3306, 3389, 4000, 4443,
	5000, 5001, 5055, 5432, 5900, 6379, 6443, 7878, 8000, 8001, 8008, 8080,
	8081, 8082, 8083, 8085, 8086, 8088, 8089, 8090, 8095, 8096, 8123, 8200,
	8443, 8444, 8448, 8686, 8787, 8880, 8888, 8920, 8989, 9000, 9001, 9090,
	9091, 9100, 9443, 10000, 11434, 19999, 25565, 27017, 32400, 51413,
}

// AllPorts returns 1..65535.
func AllPorts() []int {
	p := make([]int, 65535)
	for i := range p {
		p[i] = i + 1
	}
	return p
}

// ScanPorts returns, sorted, the ports on ip that accept a TCP connection.
// If ctx ends early the result is partial; callers should check ctx.Err().
func ScanPorts(ctx context.Context, ip string, ports []int, workers int, timeout time.Duration) []int {
	var (
		mu   sync.Mutex
		open []int
		wg   sync.WaitGroup
	)
	sem := make(chan struct{}, max(workers, 1))
	d := net.Dialer{Timeout: timeout}
loop:
	for _, p := range ports {
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(p)))
			if err != nil {
				return
			}
			c.Close()
			mu.Lock()
			open = append(open, p)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Ints(open)
	return open
}
