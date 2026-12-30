//go:build !linux && !windows

package archivemount

import "fmt"

func mountDir(string, string) (mountHandle, error) {
	return nil, fmt.Errorf("archivemount: folder mounts are not supported on this system")
}
