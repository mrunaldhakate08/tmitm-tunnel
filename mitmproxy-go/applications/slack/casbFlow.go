package slack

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

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB request handling for Slack application")
	logger.Debug("CASB request details - User: %s, URL: %s, Method: %s",
		jwtToken.Email, flow.Request.URL.String(), flow.Request.Method)

	appName := ""
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().SlackAppKey, uuid, rcuid)

	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
		access, RestrictionTemplate != nil)

	if !access {
		logger.Debug("Request headers for restricted access to Slack: %+v", flow.Request.Header)
		logger.Info("Access restricted and applying restricted response handler for Slack")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	logger.Info("Processing CASB request cookies for Slack")
	logger.Debug("Request headers before cookie processing - Headers: %+v", flow.Request.Header)

	cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
	logger.Info("CASB request cookie handling completed for Slack")
	logger.Debug("Request headers after cookie processing - Headers: %+v", flow.Request.Header)
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting SAML request modification for Slack")
	logger.Debug("Request body before SAML modification - Body: %s", string(flow.Request.Body))

	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		logger.Info("Found SAML response in request body")
		logger.Debug("Splitting SAML response into parts - SAMLResponse: %s, Parts: %d", samlResponse, len(samlResponse)/10)

		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in partitioning SAML response , SAML Response: %s, Error: %v", samlResponse, err)
		}

		logger.Debug("Shifting SAML response parts backward - SAMLResponseParts: %s, Parts: %d", samlResponseParts, len(samlResponseParts))
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in rotating SAML response parts - SAML Response Parts: %s, Error: %v", samlResponseParts, err)
		}

		logger.Info("SAML response rotated successfully")
		logger.Debug("SAML Response rotated successfully - OriginalLength: %d, RotatedLength: %d, Parts: %d",
			len(samlResponse),
			len(strings.Join(samlResponseRotated, "")),
			len(samlResponseRotated)/10)

		logger.Debug("Updating query parameter - QueryParam: SAMLResponse: %s", strings.Join(samlResponseRotated, ""))

		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
		if update {
			logger.Info("SAML Response updated successfully in request body")
			logger.Debug("Updated SAML response - UpdatedValue: %s", updatedValue)

			flow.Request.Body = []byte(updatedValue)
			logger.Debug("Updated request body - RequestBody: %s", string(flow.Request.Body))
		} else {
			logger.Error("Failed to update SAML response in request body - RequestBody: %s", string(flow.Request.Body))
		}
	}
	logger.Info("SAML request modification completed for Slack")
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB response handling for Slack application")
	logger.Debug("CASB response details - JWTToken: %v, StatusCode: %d, ContentType: %s",
		jwtToken, flow.Response.StatusCode, flow.Response.Header.Get("Content-Type"))

	appName := ""

	logger.Info("Generating nonce for Slack application")
	nonce := utility.GetApplicationNonce(flow, "slack", uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}
	logger.Debug("Nonce generated successfully - Nonce: %s", nonce)

	logger.Info("Evaluating CASB response restriction")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().SlackAppKey, uuid, rcuid)
	logger.Debug("CASB response restriction check result - Access: %v, RestrictionTemplate: %v", access, RestrictionTemplate)

	if !access {
		logger.Info("Access restricted for Slack application")
		logger.Debug("Response headers for access restriction details for Slack: %+v", flow.Response.Header)
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	headerInfo := serviceModels.NewHeaderInfo(flow)
	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		logger.Info("Response body substitution flow initiated for Slack")

		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			logger.Info("Clipboard restriction script exists for Slack")
			logger.Debug("Clipboard restriction script: %+v", clipboardScriptBody)

			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")

			logger.Debug("Applying clipboard restriction script - ContentTypeCheck: %v, ClipboardScriptBody: %s, HeaderInfo: %v", contentTypeCheck, clipboardScriptBody, headerInfo)

			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)

			logger.Info("Body substitution completed successfully for Slack")
			logger.Debug("Updating content length for Slack - OriginalLength: %d, NewLength: %d",
				headerInfo.ContentLength, len(flow.Response.Body))

			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			logger.Info("Content length updated successfully for Slack")
			logger.Debug("Response headers after body substitution - Headers: %+v", flow.Response.Header)
		}
	}
	logger.Info("Response cookie update flow initiated for Slack")
	logger.Debug("Response headers before cookie update - Headers: %+v", flow.Response.Header)

	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().SlackAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)

	logger.Debug("Response headers after cookie update - Headers: %+v", flow.Response.Header)
	logger.Info("CASB response handling completed successfully for Slack")
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting body substitution for Slack")
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes: %s, ReplacementBodyByteArr: %+v, ContentTypeCheck: %v", headerInfo, findBytes, replacementBodyByteArr, contentTypeCheck)

	if contentTypeCheck {
		logger.Info("Decoding response body for substitution")
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - Header Info: %+v, Error: %v", headerInfo, err)
			return
		}
		if len(bodyBytes) > 0 {
			logger.Info("Processing body substitution for Slack")
			logger.Debug("Applying script injections for Slack - Find Bytes: %s, BodyBytes: %s, Replacement Body Byte Arr: %+v", findBytes, bodyBytes, replacementBodyByteArr)

			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			logger.Debug("Script injections applied successfully for Slack - BodyBytes: %s", string(bodyBytes))
			logger.Info("Body substitution completed successfully for Slack")

			logger.Debug("Re-encoding response body for Slack - BodyBytes: %s, HeaderInfo: %v", string(bodyBytes), headerInfo)
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			logger.Info("Body substitution and re-encoding completed for Slack")
		}
	}
}
