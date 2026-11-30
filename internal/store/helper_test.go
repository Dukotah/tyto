package store

import "os"

// writeFile is a tiny test helper for seeding a snapshot file.
func writeFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o600)
}
