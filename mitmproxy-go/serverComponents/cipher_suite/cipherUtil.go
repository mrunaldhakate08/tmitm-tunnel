package cipher_suite

import (
	"bytes"
	"mitmproxy-go/envConfig"
)

// pad adds padding to the plaintext
func pad(src string, blockSize int) []byte {
	padding := blockSize - len(src)%blockSize
	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	return append([]byte(src), padtext...)
}

// unpad removes padding from the plaintext
func unpad(src string) string {
	length := len(src)
	unpadding := int(src[length-1])
	return src[:(length - unpadding)]
}

func xor(data []byte) []byte {
	key := envConfig.RetrieveAuthConfig().CookieEncryptionKey
	keyLen := len(key)
	output := make([]byte, len(data))

	for i := range data {
		output[i] = data[i] ^ key[i%keyLen]
	}

	return output
}
