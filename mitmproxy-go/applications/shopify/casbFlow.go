package shopify

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"strings"
)

func HandleShopifyCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string, appNameForFlow string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB request handling for shopify application")
	logger.Debug("CASB request details - User: %s, URL: %s, Method: %s",
		jwtToken.Email, flow.Request.URL.String(), flow.Request.Method)

	logger.Info("Checking CASB restriction for shopify")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, "", "request", envConfig.RetrieveStaticEnvConfig().ShopifyAppKey, uuid, rcuid)
	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
		access, RestrictionTemplate != nil)

	if !access {
		logger.Debug("Access is restricted for the shopify applying restriction template")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	logger.Debug("Request headers before cookie processing - Headers: %+v", flow.Request.Header)
	logger.Info("Access granted for shopify application, updating CASB request cookies")
	cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
	logger.Debug("Request headers after cookie processing - Headers: %+v", flow.Request.Header)
	logger.Info("CASB request cookie handling flow completed for shopify")
}

func HandleShopifyCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string, appNameForFlow string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB response handling for shopify application")
	logger.Debug("CASB response details - JWTToken: %v, StatusCode: %d, ResponseHeader: %v",
		jwtToken, flow.Response.StatusCode, flow.Response.Header)

	flow.Response.CustomParameters = map[string]interface{}{"nonce": ""}

	logger.Info("Checking CASB restriction for shopify")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, "", "response", envConfig.RetrieveStaticEnvConfig().ShopifyAppKey, uuid, rcuid)
	if !access {
		logger.Debug("Response headers for restricted access to shopify: %+v", flow.Response.Header)
		logger.Info("Applying restricted access response handler for shopify")

		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)
		logger.Info("Response body substitution flow initiated for shopify")
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			logger.Info("Clipboard restriction script exists for shopify")
			logger.Debug("Clipboard restriction script: %+v", clipboardScriptBody)
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			logger.Debug("Content type check: %v", contentTypeCheck)

			logger.Debug("Applying clipboard restriction script - ContentTypeCheck: %v, ClipboardScriptBody: %s, HeaderInfo: %v", contentTypeCheck, clipboardScriptBody, headerInfo)
			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid, appNameForFlow)
			logger.Info("Body substitution completed successfully for shopify")
			logger.Debug("Updating content length for shopify - OriginalLength: %d, NewLength: %d",
				headerInfo.ContentLength, len(flow.Response.Body))
			logger.Info("Updating content length for shopify")
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			logger.Info("Content length updated successfully for shopify")
			logger.Debug("Response headers after body substitution - Headers: %+v", flow.Response.Header)
		}
	}
	logger.Info("Response cookie update flow initiated for shopify")
	logger.Debug("Response headers before cookie update - Headers: %+v", flow.Response.Header)
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().ShopifyAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)
	logger.Info("Response cookie update flow completed for shopify")
	logger.Debug("Response headers after cookie update - Headers: %+v", flow.Response.Header)
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string, appNameForFlow string) {
	logger.SetRequestID(uuid)
	logger.Debug("Request body before SAML modification - Body: %s", string(flow.Request.Body))

	logger.Info("Stared SAML request modifier flow and checking if SAML response exists in the request body for %s", appNameForFlow)
	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		logger.Info("SAML response exists in the request body for %s", appNameForFlow)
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
		logger.Info("SAML response parts rotated successfully for %s", appNameForFlow)
		logger.Debug("SAML Response rotated successfully - OriginalLength: %d, RotatedLength: %d, Parts: %d",
			len(samlResponse),
			len(strings.Join(samlResponseRotated, "")),
			len(samlResponseRotated)/10,
		)

		logger.Debug("Updating query parameter - Rotated SAMLResponse: %s", strings.Join(samlResponseRotated, ""))
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
		if update {
			logger.Info("SAML response updated successfully for %s", appNameForFlow)
			logger.Debug("Updated SAML response - UpdatedValue: %s", updatedValue)
			flow.Request.Body = []byte(updatedValue)
			logger.Debug("Updated request body - RequestBody: %s", string(flow.Request.Body))
		} else {
			logger.Error("Failed to update SAML response in request body for %s - RequestBody: %s", appNameForFlow, string(flow.Request.Body))
		}
	}
	logger.Info("SAML request modification completed for %s", appNameForFlow)
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string, appNameForFlow string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting body substitution for %s", appNameForFlow)
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes: %s, ReplacementBodyByteArr: %+v, ContentTypeCheck: %v", headerInfo, findBytes, replacementBodyByteArr, contentTypeCheck)
	if contentTypeCheck {
		logger.Info("Decoding response body for substitution")
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - ContentType: %+v, Error: %v", headerInfo.ContentType, err)
			return
		}
		if len(bodyBytes) > 0 {
			logger.Info("Processing body substitution for %s", appNameForFlow)
			logger.Debug("Applying script injections for %s - Find Bytes: %s, BodyBytes: %s, Replacement Body Byte Arr: %+v", appNameForFlow, findBytes, bodyBytes, replacementBodyByteArr)
			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			logger.Debug("Script injections applied successfully for %s - BodyBytes: %s", appNameForFlow, string(bodyBytes))
			logger.Info("Body substitution completed successfully for %s", appNameForFlow)

			logger.Debug("Re-encoding response body for %s - BodyBytes: %s, HeaderInfo: %v", appNameForFlow, string(bodyBytes), headerInfo)
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			logger.Info("Response body re-encoded successfully for %s", appNameForFlow)
			logger.Debug("Response body substitution and re-encoding completed for %s - Headers: %+v, Body: %s", appNameForFlow, flow.Response.Header, string(flow.Response.Body))
		}
	}
}
