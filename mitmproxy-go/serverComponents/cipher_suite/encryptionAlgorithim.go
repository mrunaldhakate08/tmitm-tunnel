package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

func EncryptAES(key []byte, plaintext string, iv []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	encrypter := cipher.NewCBCEncrypter(block, iv)
	paddedText := pad(plaintext, block.BlockSize())
	ciphertext := make([]byte, len(paddedText))
	encrypter.CryptBlocks(ciphertext, paddedText)

	return hex.EncodeToString(ciphertext), nil
}

func EncryptXOR(data string, encryptionKey string) string {
	xorData := xor([]byte(data), encryptionKey)
	return base64.StdEncoding.EncodeToString(xorData)
}

func CustomEncryptCookie(cookie, browserID string) (string, error) {

	const allowedChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	key, err := deriveKey(browserID)
	if err != nil {
		return "", err
	}

	encrypted := make([]byte, len(cookie))

	for i, ch := range cookie {
		index := strings.IndexByte(allowedChars, byte(ch))
		if index == -1 {
			encrypted[i] = byte(ch)
			continue
		}
		shift := key[i%len(key)]
		newIndex := (index + shift) % len(allowedChars)
		encrypted[i] = allowedChars[newIndex]
	}
	return string(encrypted), nil
}
