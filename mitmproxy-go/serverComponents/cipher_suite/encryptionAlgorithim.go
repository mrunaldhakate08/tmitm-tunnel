package cipher_suite

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/utility"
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

func EncryptXOR(data, casbApp string) string {
	if casbApp == envConfig.RetrieveStaticEnvConfig().Office365AppKey {
		data = utility.ReverseString(data)
		return string(([]byte(data)))
	}
	xorData := xor([]byte(data))
	return base64.StdEncoding.EncodeToString(xorData)
}
