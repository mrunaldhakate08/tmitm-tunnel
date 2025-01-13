package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

func DecryptAES(key []byte, encrypted string, iv []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		fmt.Println("err Recieved in Decrypt", err)
		return "", err
	}

	decrypter := cipher.NewCBCDecrypter(block, iv)
	ciphertext, err := hex.DecodeString(encrypted)
	if err != nil {
		fmt.Println("err Recieved in Decrypt ciphertext", err)
		return "", err
	}
	plaintext := make([]byte, len(ciphertext))
	decrypter.CryptBlocks(plaintext, ciphertext)

	return unpad(string(plaintext)), nil
}

func DecryptXOR(encryptedData string, encryptionKey string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(encryptedData)
	if err != nil {
		fmt.Println("Handle this part")
		fmt.Println(encryptedData)
		return encryptedData, err
	}
	return string(xor(data, encryptionKey)), nil
}
