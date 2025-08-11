package middleware

import (
	"mitmproxy-go/applications/commonApplicationUtiltiy/applicationDomainSelectorUtility"
	"mitmproxy-go/applications/cookieManager/cookieManagerUtils"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"net/http"
)

func UpdateCASBWebsocketRequestCookies(request *http.Request, encryptionMechanism string) {
	logger.Info("Starting CASB WebSocket request cookie update")
	logger.Debug("Request details - Host: %s, URL: %s, Method: %s", 
		request.Host, 
		request.URL.String(), 
		request.Method)
	logger.Debug("Encryption mechanism: %s", encryptionMechanism)

	// Access Restriction Flow Needed to be added in it
	if len(request.Header["Cookie"]) > 0 {
		logger.Debug("Original cookie header found")
		
		CookiesMap := cookieManagerUtils.ConvertRequestCookieStringToMapCASB(request.Header.Get("Cookie"))
		logger.Debug("Converted cookie map contents CookieMapContains: %t", CookiesMap != nil)
		
		sessionKey := request.Header.Get("mo-x-session-key")
		logger.Debug("Session key found - %s", sessionKey)
		
		finalCookieValue := cookieManagerUtils.DecryptRequestCookiesStringCASB(CookiesMap, encryptionMechanism, sessionKey)
		logger.Debug("Decrypted cookie value found - %t", finalCookieValue != "")
		
		request.Header.Del("Cookie")
		logger.Debug("Deleted original cookie header")

		request.Header.Add("Cookie", finalCookieValue)
		logger.Debug("Updated cookies in header")
		
		logger.Info("CASB WebSocket request cookies updated successfully")
	} else {
		logger.Debug("No cookies found in request - Skipping cookie processing, Request URL: %s, Request Headers: %+v", request.URL.String(), request.Header)
	}
}

func WebSocketRequestMiddlewareHandler(req *http.Request) bool {
	logger.SetRequestID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId)
	logger.Info("Starting WebSocket request middleware handler")
	logger.Debug("Request details - Host: %s, URL: %s, Method: %s, Headers: %+v", 
		req.Host, 
		req.URL.String(), 
		req.Method,
		req.Header,
	)
	
	if req.Header.Get("mo-access-auth") == "" {
		logger.Debug("No mo-access-auth header found")
		return true
	} else {
		logger.Debug("mo-access-auth header found - %s", req.Header.Get("mo-access-auth"))
		
		var encryptionMechanism string
		casbApp := applicationDomainSelectorUtility.GetApplicationType(req.Host)
		logger.Debug("Detected CASB application: %s", casbApp)
		
		switch casbApp {
		case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
			encryptionMechanism = envConfig.RetrieveStaticEnvConfig().EncryptionMechanismDynamicRotEncrypt
			logger.Debug("Office365 application detected - Using DynamicRotEncrypt mechanism")
			break
		default:
			encryptionMechanism = envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor
			logger.Debug("Default application detected - Using XOR encryption mechanism")
		}

		logger.Debug("Selected %s encryption mechanism for application - %s", encryptionMechanism, casbApp)

		UpdateCASBWebsocketRequestCookies(req, encryptionMechanism)
		
		logger.Info("WebSocket request middleware processing completed for application - %s", casbApp)
		return false
	}
}
