package github

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	"mitmproxy-go/loggerComponents/logger"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	appName := ""
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB request handling for Github application")
	logger.Debug("CASB request details - User: %s, URL: %s, Method: %s",
		jwtToken.Email, flow.Request.URL.String(), flow.Request.Method)

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().GithubAppKey, uuid, rcuid)

	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
	access, RestrictionTemplate != nil)

	if !access {
		logger.Info("Access restricted for Github application")
		logger.Debug("Request headers for restricted access to Github: %+v", flow.Request.Header)

		if strings.Contains(flow.Request.Header.Get("Accept"), "application/json") {
			bodyContent := string(`{"error": "you are not allowed to perform this operation. Contact your system administrator","message": "Operation blocked by miniOrange CASB"}`)
			response := proxy.Response{
				StatusCode: 403,
				Header:     http.Header{},
				Body:       []byte(bodyContent),
			}
			flow.Response = &response
			flow.Response.Header.Set("Content-Type", "application/json; charset=UTF-8")
			return
		}

		logger.Info("Applying restricted access response handler")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	if access {
		logger.Debug("Request headers before cookie processing - Headers: %+v", flow.Request.Header)
		logger.Info("Access granted for Github application, updating CASB request cookies")

		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)

		logger.Debug("Request headers after cookie processing - Headers: %+v", flow.Request.Header)
		logger.Info("CASB request handling completed successfully for Github")
	}
}
func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	appName := ""
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB response handling for Github application")
	logger.Debug("CASB response details - JWTToken: %v, StatusCode: %d, ResponseHeader: %v",
		jwtToken, flow.Response.StatusCode, flow.Response.Header)

	logger.Info("Generating nonce for Github application")
	nonce := utility.GetApplicationNonce(flow, envConfig.RetrieveStaticEnvConfig().GithubAppKey, uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}

	logger.Debug("Generated nonce for Github application - Nonce: %s", nonce)

	logger.Info("Evaluating CASB response restriction")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().GithubAppKey, uuid, rcuid)

	logger.Debug("CASB response restriction check result - Access: %v, RestrictionTemplate: %v", access, RestrictionTemplate)

	if !access {
		logger.Debug("Response headers for restricted access to Github: %+v", flow.Response.Header)

		logger.Info("Applying restricted access response handler for Github")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)

		logger.Info("Response body substitution flow initiated for Github")
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			logger.Info("Clipboard restriction script exists for Github")
			logger.Debug("Clipboard restriction script: %+v", clipboardScriptBody)

			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")

			logger.Debug("Applying clipboard restriction script - ContentTypeCheck: %v, ClipboardScriptBody: %s, HeaderInfo: %v", contentTypeCheck, clipboardScriptBody, headerInfo)

			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)

			logger.Info("Body substitution completed successfully for Github")
			logger.Debug("Updating content length for Github - OriginalLength: %d, NewLength: %d",
				headerInfo.ContentLength, len(flow.Response.Body))

			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			logger.Info("Content length updated successfully for Github")
			logger.Debug("Response headers after body substitution - Headers: %+v", flow.Response.Header)
		}
	}
	logger.Info("Response cookie update flow initiated for Github")
	logger.Debug("Response headers before cookie update - Headers: %+v", flow.Response.Header)

	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().GithubAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)

	logger.Info("Response cookie update completed successfully for Github")
	logger.Debug("Response headers after cookie update - Headers: %+v", flow.Response.Header)
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting SAML request modification for Github")
	logger.Debug("Request body before SAML modification - Body: %s", string(flow.Request.Body))

	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		logger.Info("Found SAML response in request body")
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

		logger.Info("SAML response parts rotated successfully")
		logger.Debug("SAML Response rotated successfully - OriginalLength: %d, RotatedLength: %d, Parts: %d",
			len(samlResponse),
			len(strings.Join(samlResponseRotated, "")),
			len(samlResponseRotated)/10)

		logger.Debug("Updating query parameter - QueryParam: SAMLResponse:%s", strings.Join(samlResponseRotated, ""))
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
		if update {
			logger.Info("SAML response updated successfully")
			logger.Debug("Updated SAML response - UpdatedValue: %s", updatedValue)

			flow.Request.Body = []byte(updatedValue)
			logger.Debug("Updated request body - RequestBody: %s", string(flow.Request.Body))
		} else {
			logger.Error("Failed to update SAML response in request body - RequestBody: %s", string(flow.Request.Body))
		}
	}
	logger.Info("SAML request modification completed for Github")
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting body substitution for Github")
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes: %s, ReplacementBodyByteArr: %+v, ContentTypeCheck: %v", headerInfo, findBytes, replacementBodyByteArr, contentTypeCheck)

	if contentTypeCheck {
		logger.Info("Decoding response body for substitution")

		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - ContentType: %+v, Error: %v", headerInfo.ContentType, err)
			return
		}
		if len(bodyBytes) > 0 {
			logger.Info("Processing body substitution for Github")
			logger.Debug("Applying script injections for Github - Find Bytes: %s, BodyBytes: %s, Replacement Body Byte Arr: %+v", findBytes, bodyBytes, replacementBodyByteArr)

			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)

			logger.Debug("Script injections applied successfully for Github - BodyBytes: %s", string(bodyBytes))
			logger.Info("Body substitution completed successfully for Github")

			logger.Debug("Re-encoding response body for Github - BodyBytes: %s, HeaderInfo: %v", string(bodyBytes), headerInfo)

			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			logger.Info("Body substitution and re-encoding completed for Github")
		}
	}
}
