package scriptsinjection

import (
	"bytes"
)

func ScriptInjections(findbytes, bodyBytes []byte, replacementBodyByteArr [][]byte) []byte {
	for replacement := range replacementBodyByteArr {
		bodyBytes = bytes.ReplaceAll(bodyBytes, findbytes, replacementBodyByteArr[replacement])
	}
	return bodyBytes
}
