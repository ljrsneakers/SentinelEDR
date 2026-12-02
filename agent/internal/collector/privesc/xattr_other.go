//go:build !linux

package privesc

// readCaps cannot read Linux extended attributes off Linux, so it reports no
// capability data. The collector then audits the setuid/setgid bits alone (which
// fs.FileMode carries portably), keeping the package buildable and its
// capability-decode logic (decodeCaps) unit-testable on a non-Linux dev host.
func readCaps(root, path string) ([]byte, bool) {
	return nil, true
}
