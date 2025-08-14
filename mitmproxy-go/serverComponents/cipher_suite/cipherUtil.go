package cipher_suite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
)

const allowedChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// pad adds padding to the plaintext
func pad(src string, blockSize int) []byte {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	logger.Info("Starting padding operation")
	logger.Debug("Starting padding operation - Source Contains: %t, BlockSize: %d", src != "", blockSize)

	padding := blockSize - len(src)%blockSize
	logger.Debug("Calculated padding - Padding: %d", padding)

	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	result := append([]byte(src), padtext...)

	logger.Info("Padding operation completed")

	return result
}

// unpad removes padding from the plaintext
func unpad(src string) string {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	logger.Info("Starting unpadding operation")
	logger.Debug("Starting unpadding operation - src Contains: %t", src != "")

	length := len(src)
	unpadding := int(src[length-1])

	logger.Debug("Unpadding calculation - TotalLength: %d, Unpadding: %d", length, unpadding)

	result := src[:(length - unpadding)]
	logger.Info("Unpadding operation completed")

	return result
}

func xor(data []byte, key string) []byte {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	logger.Info("Starting XOR operation")
	logger.Debug("Starting XOR operation - Data Contains: %t, Key Contains: %v", string(data) != "", key != "")

	keyLen := len(key)
	output := make([]byte, len(data))

	for i := range data {
		output[i] = data[i] ^ key[i%keyLen]
	}

	logger.Info("XOR operation completed")
	return output
}

func deriveKey(browserID string) ([]int, error) {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	logger.Info("Starting key derivation")
	logger.Debug("Starting key derivation - BrowserID: %s", browserID)

	if len(browserID) == 0 {
		logger.Error("browserID is missing in request header")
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
	return key, nil
}