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
	logger.Debug("Starting AES encryption - Key: %s, Plaintext: %s, IV: %s", string(key), plaintext, string(iv))

	logger.Info("Creating AES cipher block")
	block, err := aes.NewCipher(key)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to create AES cipher block")
		logger.Debug("AES cipher creation failed - Key: %s, Error: %v", string(key), err)
		return "", err
	}
	logger.Debug("AES cipher block created successfully - BlockSize: %d, Block: %+v", block.BlockSize(), block)

	logger.Debug("Creating CBC encrypter")
	encrypter := cipher.NewCBCEncrypter(block, iv)
	logger.Debug("CBC encrypter created successfully - Encrypter: %+v", encrypter)

	logger.Debug("Padding plaintext for encryption")
	paddedText := pad(plaintext, block.BlockSize())
	logger.Debug("Padding completed - OriginalLength: %d, PaddedLength: %d, PaddedText: %s", len(plaintext), len(paddedText), string(paddedText))

	ciphertext := make([]byte, len(paddedText))
	logger.Debug("Starting encryption process - PaddedTextLength: %d, PaddedText: %s", len(paddedText), string(paddedText))
	encrypter.CryptBlocks(ciphertext, paddedText)
	logger.Debug("Encryption completed - CiphertextLength: %d, Ciphertext: %s", len(ciphertext), string(ciphertext))

	result := hex.EncodeToString(ciphertext)
	logger.Info("AES encryption completed successfully")
	logger.Debug("AES encryption completed successfully - OriginalLength: %d, EncryptedLength: %d, EncryptedData: %s",
		len(plaintext), len(result), result)

	return result, nil
}

func EncryptXOR(data string, encryptionKey string) string {
	logger.Info("Starting XOR encryption")
	logger.Debug("Starting XOR encryption - Data: %s, EncryptionKey: %s", data, encryptionKey)

	logger.Debug("Performing XOR operation")
	xorData := xor([]byte(data), encryptionKey)
	logger.Debug("XOR operation completed - xorData: %s", string(xorData))

	logger.Debug("Encoding XOR result to base64")
	result := base64.StdEncoding.EncodeToString(xorData)
	logger.Info("XOR encryption completed successfully")
	logger.Debug("XOR encryption completed successfully - OriginalLength: %d, EncryptedLength: %d, EncryptedData: %s",
		len(data), len(result), result)

	return result
}

func CustomEncryptCookie(cookie, browserID string) (string, error) {
	logger.Info("Starting custom cookie encryption")
	logger.Debug("Starting custom cookie encryption - Cookie: %s, BrowserID: %s", cookie, browserID)

	logger.Debug("Deriving key from browserID")
	key, err := deriveKey(browserID)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to derive key from browserID")
		logger.Debug("Key derivation failed - BrowserID: %s, Error: %v", browserID, err)
		return "", err
	}
	logger.Debug("Key derivation completed - KeyLength: %d, Key: %+v", len(key), key)

	encrypted := make([]byte, len(cookie))
	logger.Debug("Starting custom encryption process - CookieLength: %d, AllowedCharsLength: %d, Cookie: %s, AllowedChars: %s",
		len(cookie), len(allowedChars), cookie, allowedChars)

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
	logger.Info("Custom encryption completed")
	logger.Debug("Custom encryption completed - Encrypted: %s, AllowedChars: %s", string(encrypted), allowedChars)
	return string(encrypted), nil
}
