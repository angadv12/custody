package verify

import (
	"encoding/base64"
	"strconv"
)

func decodeSig(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func itoa(v uint64) string { return strconv.FormatUint(v, 10) }
