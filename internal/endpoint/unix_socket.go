package endpoint

import (
	"fmt"
	"path/filepath"
	"strings"
)

// ParseUnixSocketPath parses a Unix runtime endpoint into an absolute socket path.
func ParseUnixSocketPath(endpoint string) (string, error) {
	path := strings.TrimPrefix(endpoint, "unix://")
	path = strings.TrimPrefix(path, "unix:")
	if path == "" || !filepath.IsAbs(path) {
		return "", fmt.Errorf("CRI endpoint must be an absolute unix socket")
	}
	return filepath.Clean(path), nil
}
