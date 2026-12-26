package tunnel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// identity is who this router is to the server. It never leaves the
// agent's state directory: the router's configuration, and so its backups
// and history, do not contain it.
type identity struct {
	Seed       []byte `json:"private_key"`
	Domain     string `json:"domain,omitempty"` // the service this device belongs to
	DeviceID   string `json:"device_id,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
}

func (i *identity) key() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(i.Seed) }

func (i *identity) public() []byte { return i.key().Public().(ed25519.PublicKey) }

// sign answers a server challenge.
func (i *identity) sign(nonce string) []byte {
	return ed25519.Sign(i.key(), []byte("mahan-tunnel-v1:"+i.DeviceID+":"+nonce))
}

// settings are the choices made on the router's page.
type settings struct {
	Connect bool `json:"connect"`
	DDNS    bool `json:"ddns"`
	// Confirmed maps a service id to the router's own "ip:port" the owner
	// agreed to publish.
	Confirmed map[string]string `json:"confirmed,omitempty"`
}

type stateDir string

func (d stateDir) path(n string) string { return filepath.Join(string(d), n) }

func newIdentity() (*identity, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return &identity{Seed: seed}, nil
}

// loadIdentity reads the key, making one on first start. A damaged file is
// an error, not a reason to throw the device's identity away.
func (d stateDir) loadIdentity() (*identity, error) {
	var id identity
	err := d.read("identity.json", &id)
	if errors.Is(err, os.ErrNotExist) {
		n, err := newIdentity()
		if err != nil {
			return nil, err
		}
		return n, d.write("identity.json", n)
	}
	if err != nil {
		return nil, err
	}
	if len(id.Seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s holds no valid key", d.path("identity.json"))
	}
	return &id, nil
}

func (d stateDir) loadSettings() (*settings, error) {
	s := &settings{}
	if err := d.read("settings.json", s); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.Confirmed == nil {
		s.Confirmed = map[string]string{}
	}
	return s, nil
}

func (d stateDir) read(name string, v any) error {
	b, err := os.ReadFile(d.path(name))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s is damaged", d.path(name)) // no content in the message
	}
	return nil
}

func (d stateDir) write(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeSecret(d.path(name), b)
}

// writeSecret replaces a file in one step; only its owner can read it.
func writeSecret(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
