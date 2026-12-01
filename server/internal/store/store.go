// Package store keeps the container's small state on disk: its own key, the enrolled devices and the audit log.
package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Fingerprint is the SHA-256 of a certificate's SubjectPublicKeyInfo, in hex. It is how the phone knows the
// container and how the container knows a phone; no certificate authority is involved.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// CheckDir refuses a data directory other users could write to, and files other users could read.
func CheckDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("data directory %s: %v", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if info.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("data directory %s is writable by everyone (chmod 700)", dir)
	}
	for _, name := range []string{"browsarr.key", "devices.json", "admin.json"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s is readable by others (chmod 600)", filepath.Join(dir, name))
		}
	}
	return nil
}

// LoadIdentity returns the container's long-term key and self-signed certificate, creating them on first start.
// The certificate carries no name: nothing in it identifies the owner to a scanner.
func LoadIdentity(dir string) (tls.Certificate, string, error) {
	path := filepath.Join(dir, "browsarr.key")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().AddDate(30, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		raw = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
		if err := writeAtomic(path, raw); err != nil {
			return tls.Certificate{}, "", err
		}
	} else if err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("%s: %v", path, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert.Leaf = leaf
	return cert, Fingerprint(leaf), nil
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Device is one enrolled phone.
type Device struct {
	Fingerprint string    `json:"spki_sha256"`
	Name        string    `json:"name"`
	Created     time.Time `json:"created"`
	LastSeen    time.Time `json:"last_seen"`
	Scope       []string  `json:"scope"`
	Revoked     bool      `json:"revoked"`
	// Via says how the phone was added: "terminal" (browsarr pair) or "page" (the web page). Empty for phones
	// added before 0.1.4, which were all added at the terminal.
	Via string `json:"via,omitempty"`
}

// Devices is the device list. Only the server process writes it.
type Devices struct {
	mu   sync.Mutex
	path string
	byFP map[string]*Device
}

func OpenDevices(dir string) (*Devices, error) {
	d := &Devices{path: filepath.Join(dir, "devices.json"), byFP: map[string]*Device{}}
	raw, err := os.ReadFile(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Device
	if err := json.Unmarshal(raw, &list); err != nil {
		// a damaged list must not silently become an empty one (or worse, a half-read one)
		return nil, fmt.Errorf("%s: %v", d.path, err)
	}
	for _, dev := range list {
		d.byFP[dev.Fingerprint] = dev
	}
	return d, nil
}

func (d *Devices) save() error {
	list := d.sorted()
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(d.path, raw)
}

func (d *Devices) sorted() []Device {
	list := make([]Device, 0, len(d.byFP))
	for _, dev := range d.byFP {
		list = append(list, *dev)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created.Before(list[j].Created) })
	return list
}

func (d *Devices) List() []Device {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sorted()
}

// Active returns the device with this fingerprint when it is enrolled and not revoked.
func (d *Devices) Active(fp string) (Device, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dev, ok := d.byFP[fp]
	if !ok || dev.Revoked {
		return Device{}, false
	}
	return *dev, true
}

func (d *Devices) Add(dev Device) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.byFP[dev.Fingerprint]; exists {
		return errors.New("this device is already enrolled")
	}
	for _, other := range d.byFP {
		if !other.Revoked && strings.EqualFold(other.Name, dev.Name) {
			return fmt.Errorf("a device named %q exists already", dev.Name)
		}
	}
	d.byFP[dev.Fingerprint] = &dev
	if err := d.save(); err != nil {
		delete(d.byFP, dev.Fingerprint)
		return err
	}
	return nil
}

// find matches a name or a fingerprint prefix of at least 8 characters, and must match exactly one device.
func (d *Devices) find(ref string) (*Device, error) {
	var hit *Device
	for _, dev := range d.byFP {
		if dev.Revoked {
			continue
		}
		if strings.EqualFold(dev.Name, ref) || (len(ref) >= 8 && strings.HasPrefix(dev.Fingerprint, strings.ToLower(ref))) {
			if hit != nil {
				return nil, fmt.Errorf("%q matches more than one device", ref)
			}
			hit = dev
		}
	}
	if hit == nil {
		return nil, fmt.Errorf("no active device matches %q", ref)
	}
	return hit, nil
}

func (d *Devices) Revoke(ref string) (Device, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dev, err := d.find(ref)
	if err != nil {
		return Device{}, err
	}
	dev.Revoked = true
	if err := d.save(); err != nil {
		dev.Revoked = false
		return Device{}, err
	}
	return *dev, nil
}

func (d *Devices) SetScope(ref string, scope []string) (Device, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dev, err := d.find(ref)
	if err != nil {
		return Device{}, err
	}
	old := dev.Scope
	dev.Scope = scope
	if err := d.save(); err != nil {
		dev.Scope = old
		return Device{}, err
	}
	return *dev, nil
}

// Rename gives an active device another name; names stay unique among active devices.
func (d *Devices) Rename(ref, name string) (Device, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dev, err := d.find(ref)
	if err != nil {
		return Device{}, err
	}
	for _, other := range d.byFP {
		if other != dev && !other.Revoked && strings.EqualFold(other.Name, name) {
			return Device{}, fmt.Errorf("a device named %q exists already", name)
		}
	}
	old := dev.Name
	dev.Name = name
	if err := d.save(); err != nil {
		dev.Name = old
		return Device{}, err
	}
	return *dev, nil
}

// Seen records a successful connection; it is kept in memory and written at most once a minute.
func (d *Devices) Seen(fp string, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dev, ok := d.byFP[fp]
	if !ok {
		return
	}
	write := now.Sub(dev.LastSeen) > time.Minute
	dev.LastSeen = now
	if write {
		_ = d.save()
	}
}

// Audit is an append-only log of who connected where and what was refused. It never holds request contents,
// paths, headers, pairing codes or keys.
type Audit struct {
	mu   sync.Mutex
	path string
	days int
	// a paired phone that hammers the container must not be able to fill the disk through the log
	minute     time.Time
	inMinute   int
	suppressed int
	writes     int
}

const (
	auditPerMinute = 600
	auditMaxBytes  = 8 << 20
)

type Entry struct {
	Time time.Time `json:"time"`
	// connect | deny | unreachable | enroll | enroll_refused | revoke | scope | rename | handshake_fail | bad_request | start |
	// account_create | account_reset | login | login_fail | logout | password_change | offer |
	// search | search_end | search_busy (0.1.6: who searched which networks, how it ended and how many open ports;
	// never which ones)
	Event  string `json:"event"`
	Device string `json:"device,omitempty"`
	Dest   string `json:"dest,omitempty"`
	Remote string `json:"remote,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	Note   string `json:"note,omitempty"`
	Via    string `json:"via,omitempty"` // "proxy": the connection came through the reverse proxy listener
}

func OpenAudit(dir string, days int) *Audit {
	a := &Audit{path: filepath.Join(dir, "audit.log"), days: days}
	a.Prune(time.Now())
	return a
}

func (a *Audit) Write(e Entry) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	minute := e.Time.Truncate(time.Minute)
	if !minute.Equal(a.minute) {
		if a.suppressed > 0 {
			note, _ := json.Marshal(Entry{Time: e.Time, Event: "suppressed", Note: strconv.Itoa(a.suppressed) + " entries left out in one minute"})
			a.append(note)
		}
		a.minute, a.inMinute, a.suppressed = minute, 0, 0
	}
	a.inMinute++
	if a.inMinute > auditPerMinute {
		a.suppressed++
		return
	}
	a.append(raw)
}

func (a *Audit) append(line []byte) {
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
	info, _ := f.Stat()
	f.Close()
	a.writes++
	// when the file passes its size limit the older half is dropped
	if info != nil && info.Size() > auditMaxBytes {
		raw, err := os.ReadFile(a.path)
		if err != nil {
			return
		}
		half := raw[len(raw)/2:]
		if i := strings.IndexByte(string(half), '\n'); i >= 0 {
			half = half[i+1:]
		}
		_ = writeAtomic(a.path, half)
	}
}

// Prune drops entries older than the retention time.
func (a *Audit) Prune(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	raw, err := os.ReadFile(a.path)
	if err != nil {
		return
	}
	cutoff := now.AddDate(0, 0, -a.days)
	var keep []string
	for _, line := range strings.Split(string(raw), "\n") {
		var e Entry
		if line == "" || json.Unmarshal([]byte(line), &e) != nil || e.Time.Before(cutoff) {
			continue
		}
		keep = append(keep, line)
	}
	out := strings.Join(keep, "\n")
	if out != "" {
		out += "\n"
	}
	_ = writeAtomic(a.path, []byte(out))
}

func (a *Audit) Tail(n int) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	raw, err := os.ReadFile(a.path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
