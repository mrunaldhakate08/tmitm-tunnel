package zoho

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid, rcuid string) {
	logger := flow.Log
	logger.Info("Starting CASB request handling for zoho application, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("CASB request details - User: %s, URL: %s, Method: %s",
		jwtToken.Email, flow.Request.URL.String(), flow.Request.Method)

	hostSelector := ZohoApplicationSelector{}
	appName := hostSelector.SelectApplication(flow)
	logger.Debug("Selected application for zoho: %s", appName)

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().ZohoAppKey, uuid, rcuid)
	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
		access, RestrictionTemplate != nil)

	if !access {
		logger.Info("Access is restricted for the application so applying restricted access response handler for %s", appName)
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
	logger.Info("CASB request handling flow completed for zoho, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid, rcuid string) {
	logger := flow.Log
	logger.Info("Starting CASB response handling for zoho application, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

	hostSelector := ZohoApplicationSelector{}
	appName := hostSelector.SelectApplication(flow)
	logger.Debug("Selected application for zoho: %s", appName)

	nonce := utility.GetApplicationNonce(flow, "zoho", uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}
	logger.Debug("Generated nonce for zoho: %s", nonce)

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().ZohoAppKey, uuid, rcuid)
	if !access {
		logger.Info("Access is restricted for the application so applying restricted access response handler for %s", appName)
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)

		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			logger.Info("Clipboard restriction script exists for zoho, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			logger.Debug("Applying clipboard restriction script - ContentTypeCheck: %v, HeaderInfo: %v", contentTypeCheck, headerInfo)

			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)

			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
		}
	}
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().ZohoAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)
	logger.Info("CASB response handling flow completed for zoho, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func SamlRequestModifier(flow *proxy.Flow, uuid, rcuid string) {
	logger := flow.Log
	logger.Info("Starting SAML request modification for zoho and checking if SAMLResponse exists in the request body, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid, logger)
	if exists {
		logger.Info("Found SAML response in request body, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		logger.Debug("Splitting SAML response into parts - SAMLResponse: %s, Parts: %d", samlResponse, len(samlResponse)/10)

		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in partitioning SAML - SAMLResponse: %s, Error: %v", samlResponse, err)
		}

		logger.Debug("Shifting SAML response parts backward - SAMLResponseParts: %s, Parts: %d", samlResponseParts, len(samlResponseParts))
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in rotating SAML response parts - SAML Response Parts: %s, Error: %v", samlResponseParts, err)
		}

		logger.Info("SAML response parts rotated successfully, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		logger.Debug("Updating query parameter - Rotated SAMLResponse: %s", strings.Join(samlResponseRotated, ""))
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid, logger)
		if update {
			logger.Info("SAML response updated successfully, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			logger.Debug("Updated SAML response - UpdatedValue: %s", updatedValue)
			flow.Request.Body = []byte(updatedValue)
		} else {
			logger.Error("Failed to update SAML response in request body - RequestBody: %s", string(flow.Request.Body))
		}
	}
	logger.Info("SAML request modification completed for Zoho, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid, rcuid string) {
	logger := flow.Log
	logger.Info("Starting body substitution for zoho, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes Exists: %t, ReplacementBodyByteArr Exists: %t, ContentTypeCheck: %v", headerInfo, findBytes != nil, replacementBodyByteArr != nil, contentTypeCheck)

	if contentTypeCheck {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - ContentType: %+v, Error: %v", headerInfo.ContentType, err)
			return
		}
		if len(bodyBytes) > 0 {
			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)

			logger.Debug("Script injections applied successfully for Zoho")

			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
		}
	}
	logger.Info("Body substitution and re-encoding completed for Zoho, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
