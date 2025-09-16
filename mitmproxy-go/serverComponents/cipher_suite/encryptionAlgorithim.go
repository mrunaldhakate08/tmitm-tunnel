package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func EncryptAES(key []byte, plaintext string, iv []byte) (string, error) {
	logger.Info("Starting AES encryption")
	logger.Debug("Starting AES encryption - Key Exists: %t, Plaintext Exists: %t, IV Exists: %t", key != nil, plaintext != "", iv != nil)

	block, err := aes.NewCipher(key)
	if err != nil {
		logger.Error("Failed to create AES cipher block, Error: %v", err)
		return "", err
	}

	encrypter := cipher.NewCBCEncrypter(block, iv)

	paddedText := pad(plaintext, block.BlockSize())

	ciphertext := make([]byte, len(paddedText))
	encrypter.CryptBlocks(ciphertext, paddedText)

	result := hex.EncodeToString(ciphertext)
	logger.Info("AES encryption completed successfully")
	return result, nil
}

func EncryptXOR(data string, encryptionKey string, logger *logger.Logger) string {
	logger.Info("Starting XOR encryption")
	logger.Debug("Starting XOR encryption - Data Exists: %t, EncryptionKey Exists: %t", data != "", encryptionKey != "")

	xorData := xor([]byte(data), encryptionKey, logger)

	result := base64.StdEncoding.EncodeToString(xorData)
	logger.Info("XOR encryption completed successfully")
	return result
}

func CustomEncryptCookie(cookie, browserID string, logger *logger.Logger) (string, error) {
	logger.Info("Starting custom cookie encryption")
	logger.Debug("Starting custom cookie encryption - Cookie Exists: %t, BrowserID: %s", cookie != "", browserID)

	key, err := deriveKey(browserID)
	if err != nil {
		logger.Error("Failed to derive key from browserID, BrowserID: %s, Error: %v", browserID, err)
		return "", err
	}

	encrypted := make([]byte, len(cookie))

	for i, ch := range cookie {
		index := strings.IndexByte(allowedChars, byte(ch))
		if index == -1 {
			encrypted[i] = byte(ch)
			logger.Debug("Character not in allowed set, keeping as-is - Position: %d, Char: %c", i, ch)
			continue
		}
		shift := key[i%len(key)]
		newIndex := (index + shift) % len(allowedChars)
		encrypted[i] = allowedChars[newIndex]
	}
	logger.Info("Custom encryption completed successfully")
	return string(encrypted), nil
}
