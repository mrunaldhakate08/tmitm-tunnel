package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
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

func EncryptXOR(data string) string {
	xorData := xor([]byte(data))
	return base64.StdEncoding.EncodeToString(xorData)
}

func Base64Encode(data string) string {

	return base64.StdEncoding.EncodeToString([]byte(data))
}
