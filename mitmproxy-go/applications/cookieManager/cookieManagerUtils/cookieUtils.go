package cookieManagerUtils

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/serverComponents/cipher_suite"
	"strings"
	"time"

	"github.com/fizzywhizbang/gorot"
)

func customCookieEncryption(cookieName string, casbApp string, logger *logger.Logger) bool {
	logger.Info("Starting custom cookie encryption")
	logger.Debug("Custom cookie encryption details - CookieName: %s, CASBApp: %s", cookieName, casbApp)
	switch casbApp {

	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			// In case of Google CASB other cookies are required in frontend so we can't encrypt all cookies instead we are encrypting the only required cookie to maintain session
			if cookieName == "SID" {
				return true
			} else {
				return false
			}
		}
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			// In case of Google CASB other cookies are required in frontend so we can't encrypt all cookies instead we are encrypting the only required cookie to maintain session
			if cookieName == "OhpAuth" || cookieName == "ESTSAUTHPERSISTENT" || cookieName == "OpenIdConnect.token.v1" || cookieName == "ESTSAUTH" || cookieName == "FedAuth" || cookieName == "SignInStateCookie" || cookieName == "msal.cache.encryption" || cookieName == "ESTSAUTHLIGHT" {
				return true
			} else {
				return false
			}
		}
	case envConfig.RetrieveStaticEnvConfig().GithubAppKey:
		{
			if cookieName == "user_session" {
				return true
			} else {
				return false
			}
		}
	case envConfig.RetrieveStaticEnvConfig().DropboxAppKey:
		{
			// In case of Dropbox CASB other cookies are required in frontend so we can't encrypt all cookies instead we are encrypting the only required cookie to maintain session
			if cookieName == "lid" || cookieName == "jar" {
				return true
			} else {
				return false
			}
		}
	case envConfig.RetrieveStaticEnvConfig().SlackAppKey:
		{
			if cookieName == "d" {
				return true
			} else {
				return false
			}
		}
	case envConfig.RetrieveStaticEnvConfig().AsanaAppKey:
		{
			if cookieName == "auth_token" {
				return true
			} else {
				return false
			}
		}
	case envConfig.RetrieveStaticEnvConfig().FigmaAppKey:
		{
			if cookieName == "__Host-figma.authn" {
				return true
			} else {
				return false
			}
		}
	case envConfig.RetrieveStaticEnvConfig().WrikeAppKey:
		{
			if cookieName == "ai" {
				return true
			} else {
				return false
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ZohoAppKey:
		{
			if cookieName == "_iamadt" || cookieName == "_iambdt" {
				return true
			} else {
				return false
			}
		}
	default:
		{
			// In case of other applications all cookies can be encrypted so we are just returning true.
			return true
		}
	}
}

func ConvertRequestCookieStringToMapCASB(cookieString string, logger *logger.Logger) map[string]string {
	logger.Info("Starting convert request cookie string to map")
	cookieMap := make(map[string]string)

	// Split the cookie string by "; " to get individual cookies
	cookiePairs := strings.Split(cookieString, "; ")
	for _, pair := range cookiePairs {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) == 2 {
			cookieName := strings.TrimSpace(parts[0])
			cookieMap[cookieName] = parts[1]
		} else {
			logger.Error("Invalid cookie format")
		}
	}
	logger.Info("Convert request cookie string to map completed")
	return cookieMap
}

func DecryptRequestCookiesStringCASB(cookieMap map[string]string, encryptionMechanism string, browserID string, logger *logger.Logger) string {
	logger.Info("Decrypting request cookies string")
	logger.Debug("Decrypt request cookies string details - EncryptionMechanism: %s, BrowserID: %s", encryptionMechanism, browserID)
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
					value, err = cipher_suite.DecryptXOR(value, envConfig.RetrieveAuthConfig().CookieEncryptionKey, logger)
					if err != nil {
						logger.Error("Cookie Decrypting Error: %v", err)
					}
				}
			case envConfig.RetrieveStaticEnvConfig().EncryptionMechanismDynamicRotEncrypt:
				{
					value, err = cipher_suite.CustomDecryptCookie(value, browserID)
					if err != nil {
						logger.Error("Cookie Decrypting Error: %v", err)
					}
				}
			default:
				{
					value, err = cipher_suite.DecryptXOR(value, envConfig.RetrieveAuthConfig().CookieEncryptionKey, logger)
					if err != nil {
						logger.Error("Cookie Decrypting Error: %v", err)
					}
				}
			}
		}
		kvPairs = append(kvPairs, fmt.Sprintf("%s=%s", key, value))
	}

	// Join all the key-value pairs using "; " as separator
	resultString := strings.Join(kvPairs, "; ")
	logger.Info("Request cookies decryption flow completed")
	return resultString
}

func EncryptResponseCookieCASB(setCookieValue string, casbApp, encryptionMechanism string, expiryValue int64, uuid string, rcuid string, browserID string, logger *logger.Logger) string {
	logger.Info("Starting encrypt response cookie")
	logger.Debug("Encrypt response cookie details - CASBApp: %s, EncryptionMechanism: %s, ExpiryValue: %d, BrowserID: %s", casbApp, encryptionMechanism, expiryValue, browserID)
	if !strings.Contains(setCookieValue, "expires") {
		t := time.Unix(expiryValue, 0)
		setCookieValue += "; expires=" + t.UTC().Format("Mon, 02-Jan-2006 15:04:05 GMT")
	}
	splitCookieValue := strings.Split(setCookieValue, ";")
	cookieValue := strings.Split(splitCookieValue[0], "=")
	if !strings.Contains(cookieValue[0], "MOPROXY") && customCookieEncryption(cookieValue[0], casbApp, logger) {
		switch encryptionMechanism {
		case envConfig.RetrieveStaticEnvConfig().EncryptionMechanismRot13:
			cookieValue[1] = gorot.Encode(string(cookieValue[1])) + "_moscap"
		case envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor:
			cookieValue[1] = cipher_suite.EncryptXOR(cookieValue[1], envConfig.RetrieveAuthConfig().CookieEncryptionKey, logger) + "_moscap"
		case envConfig.RetrieveStaticEnvConfig().EncryptionMechanismDynamicRotEncrypt:
			encrypted, err := cipher_suite.CustomEncryptCookie(cookieValue[1], browserID, logger)
			if err != nil {
				logger.Error("Cookie Encryption Error: %v", err)
			}
			cookieValue[1] = encrypted + "_moscap"
		default:
			cookieValue[1] = cipher_suite.EncryptXOR(cookieValue[1], envConfig.RetrieveAuthConfig().CookieEncryptionKey, logger) + "_moscap"
		}
	}
	splitCookieValue[0] = strings.Join(cookieValue, "=")
	logger.Info("Response cookie encryption flow completed")
	return strings.Join(splitCookieValue, "; ")
}
