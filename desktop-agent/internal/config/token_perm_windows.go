//go:build windows

package config

import "os"

func tokenModeTooOpen(os.FileInfo) bool {
	// Windows ACL checks are not Unix mode bits; a normal user token file is 0666.
	return false
}
