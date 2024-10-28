package cookieManager

import "mitmproxy-go/envConfig"

func customCookieEncryption(cookieName string, casbApp string) bool {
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
			if cookieName == "OhpAuth" || cookieName == "ESTSAUTHPERSISTENT" {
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
	default:
		{
			// In case of other applications all cookies can be encrypted so we are just returning true.
			return true
		}
	}
}
