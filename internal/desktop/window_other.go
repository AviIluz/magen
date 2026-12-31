//go:build !windows

package desktop

import "errors"

// Run is only implemented natively on Windows.
func Run(uiPort int) error {
	return errors.New("native desktop window is supported on Windows only")
}
