//go:build !linux

package upgrade

func readObservedFile(string, int64, bool, bool) ([]byte, FileFact, bool, error) {
	return nil, FileFact{}, false, ErrObservationFailed
}
