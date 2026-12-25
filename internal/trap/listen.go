package trap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

const (
	maxConns        = 4096 // open connections in total
	maxConnsPerAddr = 128  // and for one address, unless it is a trusted proxy
)

// Limits counts the open connections of all listeners together, so that nobody
// can use up the memory or the file handles by opening connections.
type Limits struct {
	Proxies []netip.Prefix

	mu    sync.Mutex
	total int
	addr  map[string]int
}

// Listen opens a TCP port that respects the limits.
func (l *Limits) Listen(address string) (net.Listener, error) {
	inner, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return &limitedListener{inner, l}, nil
}

func (l *Limits) take(key string, free bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxConns || !free && l.addr[key] >= maxConnsPerAddr {
		return false
	}
	if l.addr == nil {
		l.addr = map[string]int{}
	}
	l.total++
	l.addr[key]++
	return true
}

func (l *Limits) give(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.addr[key]--; l.addr[key] <= 0 {
		delete(l.addr, key)
	}
}

type limitedListener struct {
	net.Listener
	limits *Limits
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		ip = unmap(ip)
		if key := ipKey(ip); l.limits.take(key, contains(l.limits.Proxies, ip)) {
			return &limitedConn{Conn: c, done: func() { l.limits.give(key) }}, nil
		}
		shut(c)
	}
}

type limitedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}

// unmap turns an IPv4 address that came in on an IPv6 socket back into IPv4.
func unmap(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return ip
}

func contains(nets []netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(ip)
	for _, p := range nets {
		if err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// TLS returns settings that read the certificate again when its file changes,
// so a renewal needs no restart. Without files it makes a certificate up.
func TLS(certFile, keyFile string) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	if certFile == "" {
		cert, err := selfSigned()
		config.Certificates = []tls.Certificate{cert}
		return config, err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	checked, changed := time.Now(), modified(certFile)
	config.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(checked) > time.Minute {
			checked = time.Now()
			if m := modified(certFile); !m.Equal(changed) {
				if fresh, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
					cert, changed = fresh, m
				}
			}
		}
		current := cert
		return &current, nil
	}
	return config, nil
}

func modified(file string) time.Time {
	info, err := os.Stat(file)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	t := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "web-01"}, DNSNames: []string{"web-01"},
		NotBefore: time.Now().AddDate(0, -5, 0), NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &t, &t, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

// shut closes what was only read, or what is given up. An error has nothing left to tell.
func shut(c io.Closer) { _ = c.Close() }
