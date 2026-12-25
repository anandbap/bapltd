package workload

import (
	"crypto"
	"strings"

	proto "bap-controlplane/pkg/workloadproto"
)

// EnrollResourceKey pins the key a resource observer signs its receipts with. Enrolling an
// observer again replaces its key. The caller is trusted, as for the other management methods.
func (i *Issuer) EnrollResourceKey(observer string, key crypto.PublicKey) error {
	encoded, err := proto.MarshalPublicKey(key)
	if err != nil || !strings.HasPrefix(observer, "resource:") || observer == "resource:" {
		return refused("a resource key needs an observer named resource:<audience> and a supported key")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	_, err = i.config.DB.Exec(`INSERT INTO wl_resource_keys (observer, public_key) VALUES (?, ?) ON CONFLICT(observer) DO UPDATE SET public_key = excluded.public_key`, observer, encoded)
	return err
}

// ResourceKeys returns the enrolled keys by observer.
func (i *Issuer) ResourceKeys() (map[string]crypto.PublicKey, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	rows, err := i.config.DB.Query(`SELECT observer, public_key FROM wl_resource_keys`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := map[string]crypto.PublicKey{}
	for rows.Next() {
		var observer string
		var encoded []byte
		if err := rows.Scan(&observer, &encoded); err != nil {
			return nil, err
		}
		key, err := proto.ParsePublicKey(encoded)
		if err != nil {
			return nil, err
		}
		keys[observer] = key
	}
	return keys, rows.Err()
}
