package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
)

func DecryptAES(key []byte, encrypted string, iv []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	decrypter := cipher.NewCBCDecrypter(block, iv)
	ciphertext, _ := hex.DecodeString(encrypted)
	plaintext := make([]byte, len(ciphertext))
	decrypter.CryptBlocks(plaintext, ciphertext)

	return unpad(string(plaintext)), nil
}
