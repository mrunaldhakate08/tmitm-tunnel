package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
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

func DecryptSessionCookie(encrypted, browserID string) string {

	const allowedChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	key := deriveKey(browserID)
	decrypted := make([]byte, len(encrypted))

	for i, ch := range encrypted {
		index := strings.IndexByte(allowedChars, byte(ch))
		if index == -1 {
			decrypted[i] = byte(ch)
			continue
		}
		shift := key[i%len(key)]                                           
		newIndex := (index - shift + len(allowedChars)) % len(allowedChars)
		decrypted[i] = allowedChars[newIndex]                               
	}
	return string(decrypted)
}
