package config

import "os"

func tokenFileTooOpen(info os.FileInfo) bool {
	return tokenModeTooOpen(info)
}
