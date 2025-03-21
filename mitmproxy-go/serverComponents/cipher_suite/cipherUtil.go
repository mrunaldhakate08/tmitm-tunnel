package cipher_suite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

const allowedChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
// pad adds padding to the plaintext
func pad(src string, blockSize int) []byte {
	padding := blockSize - len(src)%blockSize
	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	return append([]byte(src), padtext...)
}

// unpad removes padding from the plaintext
func unpad(src string) string {
	length := len(src)
	unpadding := int(src[length-1])
	return src[:(length - unpadding)]
}

func xor(data []byte, key string) []byte {
	keyLen := len(key)
	output := make([]byte, len(data))

	for i := range data {
		output[i] = data[i] ^ key[i%keyLen]
	}

	return output
}

func deriveKey(browserID string) ([]int, error) {
	if len(browserID) == 0 {
		return nil, fmt.Errorf("browserID is missing in request header")
	}
	hash := sha256.Sum256([]byte(browserID))
	hexHash := hex.EncodeToString(hash[:])
	key := make([]int, len(hexHash))

	for i, ch := range hexHash {
		if ch >= '0' && ch <= '9' {
			key[i] = int(ch - '0')
		} else {
			key[i] = int(ch-'a') + 10
		}
	}
	return key, nil
}