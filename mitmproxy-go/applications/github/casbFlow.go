package github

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
	"net/http"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger := flow.Log
	appName := ""
	logger.Info("Starting CASB request handling for Github application, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	logger.Debug("CASB request details - User: %s, URL: %s",
		jwtToken.Email, flow.Request.URL.String())

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().GithubAppKey, uuid, rcuid)

	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
		access, RestrictionTemplate != nil)

	if !access {
		logger.Info("Access restricted applying restricted access template for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))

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

		logger.Debug("Restriction template details - RestrictionContext: %v", RestrictionTemplate.RestrictionContext)
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	if access {
		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
	}
	logger.Info("CASB request handling completed for Github")
}
func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger := flow.Log
	appName := ""
	logger.Info("Starting CASB response handling for Github application, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	logger.Debug("CASB response details - JWTToken: %v, StatusCode: %d",
		jwtToken, flow.Response.StatusCode)

	nonce := utility.GetApplicationNonce(flow, envConfig.RetrieveStaticEnvConfig().GithubAppKey, uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}

	logger.Debug("Generated nonce for Github application - Nonce: %s", nonce)

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().GithubAppKey, uuid, rcuid)

	logger.Debug("CASB response restriction check result - Access: %v, HasRestrictionTemplate: %v", access, RestrictionTemplate != nil)

	if !access {
		logger.Info("Access restricted applying restricted access template for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
		logger.Debug("Restriction template details - RestrictionContext: %v", RestrictionTemplate.RestrictionContext)
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)

		logger.Info("Response body substitution flow initiated for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			logger.Info("Clipboard restriction script exists for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			logger.Debug("Applying clipboard restriction script - ContentTypeCheck: %v, HeaderInfo: %v", contentTypeCheck, headerInfo)

			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)

			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			logger.Debug("Updated content length in response body for Github, Content-Length: %s", flow.Response.Header.Get("Content-Length"))
		}
	}

	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().GithubAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)
	logger.Info("Response cookie update completed successfully for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting SAML request modification for Github and checking if SAMLResponse exists in the request body, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))

	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid, logger)
	if exists {
		logger.Info("Found SAML response in request body, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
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

		logger.Info("SAML response parts rotated successfully, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))

		logger.Debug("Updating query parameter - Rotated SAMLResponse: %s", strings.Join(samlResponseRotated, ""))
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid, logger)
		if update {
			logger.Info("SAML response updated successfully, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
			logger.Debug("Updated SAML response - UpdatedValue: %s", updatedValue)

			flow.Request.Body = []byte(updatedValue)
		} else {
			logger.Error("Failed to update SAML response in request body - RequestBody: %s", string(flow.Request.Body))
		}
	}
	logger.Info("SAML request modification completed for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting body substitution for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes Exists: %t, ReplacementBodyByteArr Exists: %t, ContentTypeCheck: %v", headerInfo, findBytes != nil, replacementBodyByteArr != nil, contentTypeCheck)

	if contentTypeCheck {
		logger.Info("Decoding response body for substitution, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For")	)

		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - ContentType: %+v, Error: %v", headerInfo.ContentType, err)
			return
		}
		if len(bodyBytes) > 0 {
			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			logger.Debug("Script injections applied successfully for Github - BodyBytes Exists: %t", string(bodyBytes) != "")

			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
		}
	}
	logger.Info("Body substitution and re-encoding completed for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
}
