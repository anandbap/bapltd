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

// parseProcEnv reads the variables, which follow the arguments up to an empty string. macOS hides
// those of some protected programs; nothing is then returned, and the caller refuses.
func parseProcEnv(raw []byte) ([]string, error) {
	args, err := parseProcArgs(raw)
	if err != nil {
		return nil, err
	}
	_, rest, _ := bytes.Cut(raw[4:], []byte{0})
	parts := bytes.Split(bytes.TrimLeft(rest, "\x00"), []byte{0})
	var out []string
	for _, p := range parts[len(args):] {
		if len(p) == 0 {
			break
		}
		out = append(out, string(p))
	}
	return out, nil
}
