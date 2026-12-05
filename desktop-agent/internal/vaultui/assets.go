package vaultui

import (
	"embed"
	"errors"
	"io/fs"
)

//go:embed all:web
var embedded embed.FS

var ErrAssetsNotStaged = errors.New("vault UI assets are not staged; run desktop-agent/scripts/stage-vault-ui.sh before building ua-vault-ui")

func EmbeddedAssets() (fs.FS, error) {
	return checkAssets(embedded, "web/dist")
}

func checkAssets(root fs.FS, dir string) (fs.FS, error) {
	sub, err := fs.Sub(root, dir)
	if err != nil {
		return nil, ErrAssetsNotStaged
	}
	st, err := fs.Stat(sub, "index.html")
	if err != nil || st.IsDir() {
		return nil, ErrAssetsNotStaged
	}
	return sub, nil
}

func DirAssets(root fs.FS) (fs.FS, error) {
	return checkAssets(root, ".")
}
