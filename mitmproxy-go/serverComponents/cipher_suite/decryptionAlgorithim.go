package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/utility"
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

func DecryptXOR(encryptedData, casbApp string) (string, error) {
	if casbApp == envConfig.RetrieveStaticEnvConfig().Office365AppKey {
		encryptedData = utility.ReverseString(encryptedData)
		return string([]byte(encryptedData)), nil
	}
	data, err := base64.StdEncoding.DecodeString(encryptedData)
	if err != nil {
		fmt.Println("Handle this part")
		fmt.Println(encryptedData)
		return encryptedData, err
	}
	return string(xor(data)), nil
}
