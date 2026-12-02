//go:build !linux

package hostaction

func LoadPrivateMasterKey(string) ([]byte, error) {
	return nil, ErrExecutorUnavailable
}
