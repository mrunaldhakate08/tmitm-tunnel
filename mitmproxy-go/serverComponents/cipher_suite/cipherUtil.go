package cipher_suite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mitmproxy-go/loggerComponents/logger"
)

const allowedChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
// pad adds padding to the plaintext
func pad(src string, blockSize int) []byte {
	logger.Info("Starting padding operation")
	logger.Debug("Starting padding operation - Source: %s, BlockSize: %d", src, blockSize)

	padding := blockSize - len(src)%blockSize
	logger.Debug("Calculated padding - Padding: %d", padding)

	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	result := append([]byte(src), padtext...)

	logger.Info("Padding operation completed")
	logger.Debug("Padding operation completed - Padding Result: %s", string(result))

	return result
}

// unpad removes padding from the plaintext
func unpad(src string) string {
	logger.Info("Starting unpadding operation")
	logger.Debug("Starting unpadding operation - src: %s", src)

	length := len(src)
	unpadding := int(src[length-1])

	logger.Debug("Unpadding calculation - TotalLength: %d, Unpadding: %d", length, unpadding)

	result := src[:(length - unpadding)]
	logger.Info("Unpadding operation completed")
	logger.Debug("Unpadding operation completed - Unpadding Result: %s", string(result))

	return result
}

func xor(data []byte, key string) []byte {
	logger.Info("Starting XOR operation")
	logger.Debug("Starting XOR operation - Data: %s, Key Contains: %v", string(data), key != "")

	keyLen := len(key)
	output := make([]byte, len(data))

	for i := range data {
		output[i] = data[i] ^ key[i%keyLen]
	}

	logger.Info("XOR operation completed")
	logger.Debug("XOR operation completed - input: %s, output: %s", string(data), string(output))
	return output
}

func deriveKey(browserID string) ([]int, error) {
	logger.Info("Starting key derivation")
	logger.Debug("Starting key derivation - BrowserID: %s", browserID)

	if len(browserID) == 0 {
		logger.ErrorWithErr(fmt.Errorf("browserID is missing in request header"), "BrowserID is empty")
		logger.Debug("Key derivation failed - BrowserID: %s", browserID)
		return nil, fmt.Errorf("browserID is missing in request header")
	}

	logger.Debug("Computing SHA256 hash of browserID")
	hash := sha256.Sum256([]byte(browserID))
	hexHash := hex.EncodeToString(hash[:])
	logger.Debug("SHA256 hash computed - HexHash: %s", hexHash)

	key := make([]int, len(hexHash))
	logger.Debug("Converting hex hash to integer key")

	for i, ch := range hexHash {
		if ch >= '0' && ch <= '9' {
			key[i] = int(ch - '0')
		} else {
			key[i] = int(ch-'a') + 10
		}
	}
	logger.Info("Key derivation completed")
	logger.Debug("Key derivation completed - Key Contains: %v", key != nil)
	return key, nil
}