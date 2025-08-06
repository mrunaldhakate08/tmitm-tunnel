package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func DecryptAES(key []byte, encrypted string, iv []byte) (string, error) {
	logger.Info("Starting AES decryption")
	logger.Debug("Starting AES decryption - Key: %s, Encrypted: %s, IV: %s",
		string(key), encrypted, string(iv))

	logger.Debug("Creating AES cipher block")
	block, err := aes.NewCipher(key)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to create AES cipher block")
		logger.Debug("AES cipher creation failed - Key: %s, Error: %v", string(key), err)
		return "", err
	}
	logger.Info("AES cipher block created successfully")

	logger.Debug("Creating CBC decrypter")
	decrypter := cipher.NewCBCDecrypter(block, iv)
	logger.Debug("CBC decrypter created successfully - BlockSize: %d, Decrypter: %v", block.BlockSize(), decrypter)

	logger.Debug("Decoding hex string to ciphertext")
	ciphertext, err := hex.DecodeString(encrypted)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to decode hex string to ciphertext")
		logger.Debug("Hex decoding failed - Encrypted: %s, Error: %v", encrypted, err)
		return "", err
	}
	logger.Debug("Hex decoding completed - Ciphertext: %s", string(ciphertext))

	plaintext := make([]byte, len(ciphertext))
	logger.Debug("Starting decryption process - Plaintext: %s", string(plaintext))
	decrypter.CryptBlocks(plaintext, ciphertext)
	logger.Debug("Decryption completed - Plaintext: %s, Ciphertext: %s", string(plaintext), string(ciphertext))

	result := unpad(string(plaintext))
	logger.Info("AES decryption completed successfully")
	logger.Debug("AES decryption completed successfully - OriginalLength: %d, DecryptedLength: %d, DecryptedData: %s",
		len(encrypted), len(result), result)

	return result, nil
}

func DecryptXOR(encryptedData string, encryptionKey string) (string, error) {
	logger.Info("Starting XOR decryption")
	logger.Debug("Starting XOR decryption - EncryptedData: %s, EncryptionKey: %s", encryptedData, encryptionKey)

	logger.Debug("Decoding base64 encrypted data")
	data, err := base64.StdEncoding.DecodeString(encryptedData)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to decode base64 encrypted data")
		logger.Debug("Base64 decoding failed - EncryptedData: %s, Error: %v", encryptedData, err)
		logger.Debug("Returning original encrypted data due to base64 decode failure")
		return encryptedData, err
	}
	logger.Debug("Base64 decoding completed - DecodedLength: %d, Data: %s", len(data), string(data))

	result := string(xor(data, encryptionKey))
	logger.Info("XOR decryption completed successfully")
	logger.Debug("XOR decryption completed successfully - OriginalLength: %d, DecryptedLength: %d, DecryptedData: %s",
		len(encryptedData), len(result), result)

	return result, nil
}

func CustomDecryptCookie(encrypted, browserID string) (string, error) {
	logger.Info("Starting custom cookie decryption")
	logger.Debug("Starting custom cookie decryption - Encrypted: %s, BrowserID: %s", encrypted, browserID)

	logger.Debug("Deriving key from browserID")
	key, err := deriveKey(browserID)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to derive key from browserID")
		logger.Debug("Key derivation failed - BrowserID: %s, Error: %v", browserID, err)
		return "", err
	}
	logger.Debug("Key derivation completed - KeyLength: %d, Key: %+v", len(key), key)

	decrypted := make([]byte, len(encrypted))
	logger.Debug("Starting custom decryption process - Encrypted: %s, AllowedChars: %s", encrypted, allowedChars)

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
	logger.Debug("Custom decryption completed - DecryptedLength: %d, DecryptedData: %s, AllowedChars: %s", len(decrypted), string(decrypted), allowedChars)

	return string(decrypted), nil
}
