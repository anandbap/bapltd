package identityd

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// parseProcArgs reads macOS's kern.procargs2: the argument count, the executable's path, zero padding,
// then the arguments, each ended by a zero.
func parseProcArgs(raw []byte) ([]string, error) {
	bad := errors.New("unreadable process arguments")
	if len(raw) < 4 {
		return nil, bad
	}
	argc := int(binary.LittleEndian.Uint32(raw))
	_, rest, found := bytes.Cut(raw[4:], []byte{0})
	if !found || argc < 1 || argc > len(rest) {
		return nil, bad
	}
	parts := bytes.Split(bytes.TrimLeft(rest, "\x00"), []byte{0})
	if len(parts) <= argc {
		return nil, bad
	}
	args := make([]string, argc)
	for i := range args {
		args[i] = string(parts[i])
	}
	return args, nil
}
