//go:build !linux

package pkginventory

func defaultRPMQuery(string) RPMQueryFunc { return nil }
