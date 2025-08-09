package office365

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
	"net/http"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB request handling for office365 application")
	logger.Debug("CASB request details - User: %s, URL: %s, Method: %s",
		jwtToken.Email, flow.Request.URL.String(), flow.Request.Method)

	hostSelector := Office365ApplicationSelector{}
	logger.Info("Selecting application for office365")
	appName := hostSelector.SelectApplication(flow.Request.URL.Host, flow.Request.URL.Path+flow.Request.URL.RawQuery)
	logger.Debug("Selected application for office365: %s", appName)

	logger.Info("Checking CASB restriction for office365")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", "office365", uuid, rcuid)
	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
		access, RestrictionTemplate != nil)

	if !access {
		logger.Debug("Access is restricted for the office365 application: %s", appName)

		logger.Info("Checking if the request header contains Accept as application/json")
		if strings.Contains(flow.Request.Header.Get("Accept"), "application/json") {
			bodyContent := string(`{"error": "you are not allowed to perform this operation. Contact your system administrator","message": "Operation blocked by miniOrange CASB"}`)
			response := proxy.Response{
				StatusCode: 403,
				Header:     http.Header{},
				Body:       []byte(bodyContent),
			}
			flow.Response = &response
			logger.Debug("Response for restricted access of office365 application: %v", flow.Response)
			logger.Info("Setting content type for office365 application restricted access")
			flow.Response.Header.Set("Content-Type", "application/json; charset=UTF-8")
			logger.Info("Returning restricted access response for office365 application")
			return
		}
		logger.Info("Applying restricted access response handler for office365")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	if access {
		logger.Debug("Request headers before cookie processing - Headers: %+v", flow.Request.Header)
		logger.Info("Access granted for office365 application, updating CASB request cookies")
		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismDynamicRotEncrypt, uuid, rcuid)
		logger.Debug("Request headers after cookie processing - Headers: %+v", flow.Request.Header)
		logger.Info("CASB request cookie handling flow completed for office365")
	}
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB response handling for office365 application")
	logger.Debug("CASB response details - JWTToken: %v, StatusCode: %d, ResponseHeader: %v",
		jwtToken, flow.Response.StatusCode, flow.Response.Header)

	hostSelector := Office365ApplicationSelector{}
	logger.Info("Selecting application for office365")
	appName := hostSelector.SelectApplication(flow.Request.URL.Host, flow.Request.URL.RequestURI())
	logger.Debug("Selected application for office365: %s", appName)

	logger.Info("Getting application nonce for office365")
	nonce := utility.GetApplicationNonce(flow, "office365", uuid, rcuid)
	logger.Debug("Generated nonce for office365: %s", nonce)

	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}

	logger.Info("Checking CASB restriction for office365")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", "office365", uuid, rcuid)
	if !access {
		logger.Debug("Response headers for restricted access to office365: %+v", flow.Response.Header)
		logger.Info("Applying restricted access response handler for office365")

		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	logger.Info("Checking if the request is for Microsoft Office or related services for office365")
	if strings.Contains(flow.Request.URL.Host, ".office.com") ||
		strings.Contains(flow.Request.URL.Host, "teams.microsoft.com") ||
		strings.Contains(flow.Request.URL.Host, ".sharepoint.com") ||
		strings.Contains(flow.Request.URL.Host, ".officeapps.live.com") {

		// Check if there's a RestrictionTemplate and it requires body injection
		if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
			// Create header information
			headerInfo := serviceModels.NewHeaderInfo(flow)

			logger.Info("Response body substitution flow initiated for office365")
			clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
			if exists {
				logger.Info("Clipboard restriction script exists for office365")
				logger.Debug("Clipboard restriction script: %+v", clipboardScriptBody)

				contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")

				logger.Debug("Applying clipboard restriction script - ContentTypeCheck: %v, ClipboardScriptBody: %s, HeaderInfo: %v", contentTypeCheck, clipboardScriptBody, headerInfo)
				bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)
				logger.Info("Body substitution completed successfully for office365")
				logger.Debug("Updating content length for office365 - OriginalLength: %d, NewLength: %d",
					headerInfo.ContentLength, len(flow.Response.Body))

				utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
				logger.Info("Content length updated successfully for office365")
				logger.Debug("Response headers after body substitution - Headers: %+v", flow.Response.Header)
			}
		}
	}
	if access {
		logger.Info("Response cookie update flow initiated for office365")
		logger.Debug("Response headers before cookie update - Headers: %+v", flow.Response.Header)
		cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().Office365AppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismDynamicRotEncrypt, jwtToken.Expiry, uuid, rcuid)
		logger.Info("Response cookie update flow completed for office365")
		logger.Debug("Response headers after cookie update - Headers: %+v", flow.Response.Header)
	}
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Debug("Request body before SAML modification - Body: %s", string(flow.Request.Body))

	logger.Info("Stared SAML request modifier flow and checking if SAML response exists in the request body for office365")
	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		logger.Info("SAML response exists in the request body for office365")
		logger.Debug("Splitting SAML response into parts - SAMLResponse: %s, Parts: %d", samlResponse, len(samlResponse)/10)

		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in partitioning SAML - samlResponse: %s, Error: %v", samlResponse, err)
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
			len(samlResponseRotated)/10,
		)

		logger.Debug("Updating query parameter - Rotated SAMLResponse: %s", strings.Join(samlResponseRotated, ""))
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
	logger.Info("SAML request modification completed for office365")
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting body substitution for office365")
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes: %s, ReplacementBodyByteArr: %+v, ContentTypeCheck: %v", headerInfo, findBytes, replacementBodyByteArr, contentTypeCheck)

	if contentTypeCheck {
		logger.Info("Decoding response body for substitution")
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - ContentType: %+v, Error: %v", headerInfo.ContentType, err)
			return
		}
		if len(bodyBytes) > 0 {
			logger.Info("Processing body substitution for office365")
			logger.Debug("Applying script injections for office365 - Find Bytes: %s, BodyBytes: %s, Replacement Body Byte Arr: %+v", findBytes, bodyBytes, replacementBodyByteArr)

			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			logger.Debug("Script injections applied successfully for office365 - BodyBytes: %s", string(bodyBytes))
			logger.Info("Body substitution completed successfully for office365")

			logger.Debug("Re-encoding response body for office365 - BodyBytes: %s, HeaderInfo: %v", string(bodyBytes), headerInfo)
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			logger.Info("Response body re-encoded successfully for office365")
			logger.Debug("Response headers after body substitution - Headers: %+v", flow.Response.Header)
		}
	}
}
