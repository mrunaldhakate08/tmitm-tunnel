package cookieManager

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	"regexp"
	"strings"
	"time"

	"github.com/fizzywhizbang/gorot"
)

func ConvertRequestCookieStringToMapCASB(cookieString string) map[string]string {
	cookieMap := make(map[string]string)

	// Split the cookie string by "; " to get individual cookies
	cookiePairs := strings.Split(cookieString, "; ")
	for _, pair := range cookiePairs {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) == 2 {
			cookieName := strings.TrimSpace(parts[0])
			cookieMap[cookieName] = parts[1]
		} else {
			fmt.Println("Invalid cookie format:", pair)
		}
	}

	return cookieMap
}

func DecryptRequestCookiesStringCASB(cookieMap map[string]string, encryptionMechanism string) string {
	var kvPairs []string
	var err error

	// Iterate over the map and concatenate each key and value
	for key, value := range cookieMap {
		if strings.Contains(value, "_moscap") && !strings.Contains(key, "MOPROXY") {
			value = strings.ReplaceAll(value, "_moscap", "")
			switch encryptionMechanism {
			case envConfig.RetrieveStaticEnvConfig().EncryptionMechanismRot13:
				value = gorot.Decode(value)
			case envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor:
				{
					value, err = cipher_suite.DecryptXOR(value)
					if err != nil {
						fmt.Println("Cookie Decrypting Error: ", err)
					}
				}
			default:
				{
					value, err = cipher_suite.DecryptXOR(value)
					if err != nil {
						fmt.Println("Cookie Decrypting Error: ", err)
					}
				}
			}
		}
		kvPairs = append(kvPairs, fmt.Sprintf("%s=%s", key, value))
	}

	// Join all the key-value pairs using "; " as separator
	resultString := strings.Join(kvPairs, "; ")

	return resultString
}

func EncryptResponseCookieCASB(setCookieValue string, casbApp, encryptionMechanism string, expiryValue int64, uuid string, rcuid string) string {
	if !strings.Contains(setCookieValue, "expires") {
		t := time.Unix(expiryValue, 0)
		setCookieValue += "; expires=" + t.UTC().Format("Mon, 02-Jan-2006 15:04:05 GMT")
	}
	splitCookieValue := strings.Split(setCookieValue, ";")
	cookieValue := strings.Split(splitCookieValue[0], "=")
	if !strings.Contains(cookieValue[0], "MOPROXY") && customCookieEncryption(cookieValue[0], casbApp) {
		switch encryptionMechanism {
		case envConfig.RetrieveStaticEnvConfig().EncryptionMechanismRot13:
			cookieValue[1] = gorot.Encode(string(cookieValue[1])) + "_moscap"
		case envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor:
			cookieValue[1] = cipher_suite.EncryptXOR(cookieValue[1]) + "_moscap"
		default:
			cookieValue[1] = cipher_suite.EncryptXOR(cookieValue[1]) + "_moscap"
		}
	}
	splitCookieValue[0] = strings.Join(cookieValue, "=")

	return strings.Join(splitCookieValue, "; ")
}

func UpdateResponseCookieArrCASB(setCookieArr []string, casbApp, encryptionMechanism string, expiryValue int64, uuid string, rcuid string) ([]string, bool) {
	for i := 0; i < len(setCookieArr); i++ {
		setCookieArr[i] = EncryptResponseCookieCASB(setCookieArr[i], casbApp, encryptionMechanism, expiryValue, uuid, rcuid)
	}
	return setCookieArr, true
}

func UpdateCASBRequestCookies(flow *proxy.Flow, encryptionMechanism string, uuid string, rcuid string) {
	// Access Restriction Flow Needed to be added in it
	if len(flow.Request.Header["Cookie"]) > 0 {
		CookiesMap := ConvertRequestCookieStringToMapCASB(flow.Request.Header.Get("Cookie"))
		finalCookieValue := DecryptRequestCookiesStringCASB(CookiesMap, encryptionMechanism)
		flow.Request.Header.Del("Cookie")
		flow.Request.Header.Add("Cookie", finalCookieValue)
	}
}

func UpdateCASBResponseCookies(flow *proxy.Flow, casbApp, encryptionMechanism string, expiryValue int64, uuid string, rcuid string) {
	updatedCookie, updateCookieCheck := UpdateResponseCookieArrCASB(flow.Response.Header["Set-Cookie"], casbApp, encryptionMechanism, expiryValue, uuid, rcuid)
	if updateCookieCheck {
		flow.Response.Header.Del("Set-Cookie")
		for j := 0; j < len(updatedCookie); j++ {
			flow.Response.Header.Add("Set-Cookie", updatedCookie[j])
		}
	}
}

func RemoveAccessTokenFromRequest(flow *proxy.Flow) {
	pattern := `MOPROXYTOKEN[^;]*;`

	re := regexp.MustCompile(pattern)
	result := re.ReplaceAllString(flow.Request.Header.Get("Cookie"), "")

	flow.Request.Header.Del("Cookie")
	flow.Request.Header.Set("Cookie", result)
}
