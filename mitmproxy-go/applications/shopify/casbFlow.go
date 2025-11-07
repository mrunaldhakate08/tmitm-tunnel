package shopify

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

func HandleShopifyCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string, appNameForFlow string) {
	logger := flow.Log
	logger.Info("Starting CASB request handling for shopify application, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("CASB request details - User: %s, URL: %s, Method: %s",
		jwtToken.Email, flow.Request.URL.String(), flow.Request.Method)

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, "", "request", envConfig.RetrieveStaticEnvConfig().ShopifyAppKey, uuid, rcuid)
	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
		access, RestrictionTemplate != nil)

	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	} else {
		// Determine the appName using ShopifyOptionMenuSelector
		menuSelector := ShopifyOptionMenuSelector{}
		appName := menuSelector.SelectOption(flow)
		if appName != "" {
			access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().ShopifyAppKey, uuid, rcuid)
			logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v", access, RestrictionTemplate != nil)
			if !access {
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
			}
		}
	}

	cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
	logger.Info("CASB request handling flow completed for shopify, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func HandleShopifyCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string, appNameForFlow string) {
	logger := flow.Log
	logger.Info("Starting CASB response handling for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

	flow.Response.CustomParameters = map[string]interface{}{"nonce": ""}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, "", "response", envConfig.RetrieveStaticEnvConfig().ShopifyAppKey, uuid, rcuid)
	logger.Debug("CASB response restriction check result - Access: %v, HasRestrictionTemplate: %v", access, RestrictionTemplate != nil)
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)
		logger.Info("Response body substitution flow initiated for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			logger.Info("Clipboard restriction script exists for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			logger.Debug("Content type check: %v, HeaderInfo: %v", contentTypeCheck, headerInfo)

			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid, appNameForFlow)

			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			logger.Debug("Content length updated successfully for %s - ContentLength: %s", appNameForFlow, flow.Response.Header.Get("Content-Length"))
		}
	}
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().ShopifyAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)
	logger.Info("CASB response handling flow completed for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string, appNameForFlow string) {
	logger := flow.Log
	logger.Info("Stared SAML request modifier flow and checking if SAML response exists in the request body for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid, logger)
	if exists {
		logger.Info("SAML response exists in the request body for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		logger.Debug("Splitting SAML response into parts - SAMLResponse: %s, Parts: %d", samlResponse, len(samlResponse)/10)
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in partitioning SAML for %s - samlResponse: %s, Error: %v", appNameForFlow, samlResponse, err)
		}

		logger.Debug("Shifting SAML response parts backward - SAMLResponseParts: %s, Parts: %d", samlResponseParts, len(samlResponseParts))
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in rotating SAML response parts for %s - SAML Response Parts: %s, Error: %v", appNameForFlow, samlResponseParts, err)
		}
		logger.Info("SAML response parts rotated successfully for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

		logger.Debug("Updating query parameter - Rotated SAMLResponse: %s", strings.Join(samlResponseRotated, ""))
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid, logger)
		if update {
			logger.Info("SAML response updated successfully for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			logger.Debug("Updated SAML response - UpdatedValue: %s", updatedValue)
			flow.Request.Body = []byte(updatedValue)
		} else {
			logger.Error("Failed to update SAML response in request body for %s - RequestBodyContains: %v", appNameForFlow, string(flow.Request.Body) != "")
		}
	}
	logger.Info("SAML request modification completed for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string, appNameForFlow string) {
	logger := flow.Log
	logger.Info("Starting body substitution for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes Exists: %t, ReplacementBodyByteArr Exists: %t, ContentTypeCheck: %v", headerInfo, findBytes != nil, replacementBodyByteArr != nil, contentTypeCheck)
	if contentTypeCheck {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - Error: %v", err)
			return
		}
		if len(bodyBytes) > 0 {
			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)

			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
		}
	}
	logger.Debug("Body substitution and re-encoding completed for %s, IP: %s, URL: %s", appNameForFlow, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
