package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func DecryptAES(key []byte, encrypted string, iv []byte) (string, error) {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	logger.Info("Starting AES decryption")
	logger.Debug("Starting AES decryption - Key Contains: %v, Encrypted Contains: %t, IV Contains: %v",
		key != nil, encrypted, iv != nil)

	logger.Debug("Creating AES cipher block")
	block, err := aes.NewCipher(key)
	if err != nil {
		logger.Error("Failed to create AES cipher block: Error: %v", err)
		return "", err
	}
	logger.Info("AES cipher block created successfully")

	logger.Debug("Creating CBC decrypter")
	decrypter := cipher.NewCBCDecrypter(block, iv)
	logger.Debug("CBC decrypter created successfully - BlockSize: %d, Decrypter Contains: %v", block.BlockSize(), decrypter != nil)

	logger.Debug("Decoding hex string to ciphertext")
	ciphertext, err := hex.DecodeString(encrypted)
	if err != nil {
		logger.Error("Failed to decode hex string to ciphertext: Error: %v", err)
		return "", err
	}
	logger.Debug("Hex decoding completed - Ciphertext Contains: %t", string(ciphertext) != "")

	plaintext := make([]byte, len(ciphertext))
	logger.Debug("Starting decryption process - Plaintext Contains: %t", string(plaintext) != "")
	decrypter.CryptBlocks(plaintext, ciphertext)

	result := unpad(string(plaintext))
	logger.Info("AES decryption completed successfully")
	return result, nil
}

func DecryptXOR(encryptedData string, encryptionKey string) (string, error) {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	logger.Info("Starting XOR decryption")
	logger.Debug("Starting XOR decryption - EncryptedData Contains: %t, EncryptionKey Contains: %v", encryptedData != "", encryptionKey != "")

	logger.Debug("Decoding base64 encrypted data")
	data, err := base64.StdEncoding.DecodeString(encryptedData)
	if err != nil {
		logger.Error("Failed to decode base64 encrypted data: Error: %v", err)
		return encryptedData, err
	}
	logger.Debug("Base64 decoding completed - Data Contains: %t", string(data) != "")

	result := string(xor(data, encryptionKey))
	logger.Info("XOR decryption completed successfully")
	return result, nil
}

func CustomDecryptCookie(encrypted, browserID string) (string, error) {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	logger.Info("Starting custom cookie decryption")
	logger.Debug("Starting custom cookie decryption - Encrypted Contains: %t, BrowserID: %s", encrypted != "", browserID)

	logger.Debug("Deriving key from browserID")
	key, err := deriveKey(browserID)
	if err != nil {
		logger.Error("Failed to derive key from browserID: Error: %v", err)
		return "", err
	}
	logger.Debug("Key derivation completed - Key Contains: %v", key != nil)

	decrypted := make([]byte, len(encrypted))
	logger.Debug("Starting custom decryption process - Encrypted Contains: %t, AllowedChars: %s", encrypted != "", allowedChars)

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
