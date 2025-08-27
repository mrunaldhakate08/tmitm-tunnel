package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func DecryptAES(key []byte, encrypted string, iv []byte, logger *logger.Logger) (string, error) {
	logger.Info("Starting AES decryption")
	logger.Debug("Starting AES decryption - Key Exists: %t, Encrypted Exists: %t, IV Exists: %t",
		key != nil, encrypted != "", iv != nil)

	block, err := aes.NewCipher(key)
	if err != nil {
		logger.Error("Failed to create AES cipher block: Error: %v", err)
		return "", err
	}

	decrypter := cipher.NewCBCDecrypter(block, iv)
	logger.Debug("CBC decrypter created successfully - BlockSize: %d, Decrypter Exists: %t", block.BlockSize(), decrypter != nil)

	ciphertext, err := hex.DecodeString(encrypted)
	if err != nil {
		logger.Error("Failed to decode hex string to ciphertext: Error: %v", err)
		return "", err
	}

	plaintext := make([]byte, len(ciphertext))
	decrypter.CryptBlocks(plaintext, ciphertext)

	result := unpad(string(plaintext), logger)
	logger.Info("AES decryption completed successfully")
	return result, nil
}

func DecryptXOR(encryptedData string, encryptionKey string, logger *logger.Logger) (string, error) {
	logger.Info("Starting XOR decryption")
	logger.Debug("Starting XOR decryption - EncryptedData Exists: %t, EncryptionKey Exists: %t", encryptedData != "", encryptionKey != "")

	data, err := base64.StdEncoding.DecodeString(encryptedData)
	if err != nil {
		logger.Error("Failed to decode base64 encrypted data: Error: %v", err)
		return encryptedData, err
	}

	result := string(xor(data, encryptionKey, logger))
	logger.Info("XOR decryption completed successfully")
	return result, nil
}

func CustomDecryptCookie(encrypted, browserID string) (string, error) {
	logger.Info("Starting custom cookie decryption")
	logger.Debug("Starting custom cookie decryption - Encrypted Exists: %t, BrowserID: %s", encrypted != "", browserID)

	key, err := deriveKey(browserID)
	if err != nil {
		logger.Error("Failed to derive key from browserID: Error: %v", err)
		return "", err
	}

	decrypted := make([]byte, len(encrypted))

	for i, ch := range encrypted {
		index := strings.IndexByte(allowedChars, byte(ch))
		if index == -1 {
			decrypted[i] = byte(ch)
			logger.Debug("Character not in allowed set, keeping as-is - Position: %d, Char: %c", i, ch)
			continue
		}
		shift := key[i%len(key)]
		newIndex := (index - shift + len(allowedChars)) % len(allowedChars)
		decrypted[i] = allowedChars[newIndex]
	}
	logger.Info("Custom decryption completed successfully")
	return string(decrypted), nil
}
