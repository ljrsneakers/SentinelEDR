//go:build !linux

package configupdate

// readTrustAnchor fails closed: ownership, link count and no-follow anchoring
// of the configuration trust anchor can only be proven with Linux semantics.
func readTrustAnchor(string, uint32) ([]byte, error) {
	return nil, ErrConfigUpdateFailed
}
