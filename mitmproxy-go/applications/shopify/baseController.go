package shopify

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func getApplicationFlowConfigShopifyPlus(jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) *shopifyPlusModel {
	return &shopifyPlusModel{
		cloudAccessSecurityBroker: jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyCasb],
	}
}

func getApplicationFlowConfigShopifyNonPlus(jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) *shopifyNonPlusModel {
	if jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeySso] == false {
		return nil
	} else {
		return &shopifyNonPlusModel{
			singleSignOn:              jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeySso],
			multiStaffLogin:           jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyMultiStaff],
			cloudAccessSecurityBroker: jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyCasb],
		}
	}
}

func BaseControllerShopify(flow *proxy.Flow, webCycleType string) {
	logger.Info("Starting base controller for shopify")
	logger.Debug("Request details - Method: %s, URL: %s, Host: %s, RequestHeader: %v",
		flow.Request.Method,
		flow.Request.URL.String(),
		flow.Request.URL.Host,
		flow.Request.Header)

	/*
		[+] Conditions:
				Shopify Non-Plus:
					1) By default SSO is enabled for shopify non-plus
					2) If Multi Staff is enabled then multi-staff controllers will be triggered.
					3) If CASB is enabled then CASB controllers will be triggered.

				Shopify Plus
					1) SSO and MSA doesn't exist
					2) Only CASB exists

		[+] SSO doesn't require cookie encryption
		[+] CASB requires cookie encryption
	*/

	var tokenValue, sessionKey, uuid, morcuid string
	var updateUuid bool
	var err error
	var jwtToken *jwtOperations.ProxyToken

	logger.Info("Checking if custom parameters are present for shopify")
	if flow.Request.CustomParameters != nil {
		logger.Info("Custom parameters are present for shopify")
		logger.Debug("Custom parameters for shopify: %v", flow.Request.CustomParameters)
		sessionKey = flow.Request.CustomParameters["sessionKey"].(string)
		logger.Debug("SessionKey fetched from custom parameters for shopify - SessionKey: %s", sessionKey)
		tokenValue = flow.Request.CustomParameters["jwt-token"].(string)
		logger.Debug("TokenValue fetched from custom parameters for shopify - TokenValue: %s", tokenValue)
		flow.Request.Header.Set("Macaddress", flow.Request.CustomParameters["Macaddress"].(string))
		logger.Debug("Request Header after adding Macaddress from custom parameters: %v", flow.Request.Header)
		flow.Request.Header.Set("Ostype", flow.Request.CustomParameters["Ostype"].(string))
		logger.Debug("Request Header after adding Ostype from custom parameters: %v", flow.Request.Header)

		logger.Debug("Parsing JWT token for shopify - TokenValue: %s", tokenValue)
		jwtToken, err = jwtOperations.ParseJWTToken(tokenValue)
		if jwtToken != nil {
			jwtToken.SessionKey = sessionKey
			uuid, updateUuid = flow.Request.CustomParameters["uuid"].(string), flow.Request.CustomParameters["updateUuid"].(bool)
			logger.Debug("JWT token fetched successfully - JWTToken: %v, UUID: %s, UpdateUUID: %v", jwtToken, uuid, updateUuid)
		} else {
			uuid, updateUuid = "", false
			logger.Debug("No JWT token found, UUID processing skipped - TokenValue: %s", tokenValue)
		}

		morcuid = flow.Request.CustomParameters["morcuid"].(string)

	} else {
		logger.Info("No custom parameters found for shopify, fetching from request header")
		flow.Request.CustomParameters = make(map[string]interface{})
		sessionKey = flow.Request.Header.Get("mo-x-session-key")
		logger.Debug("SessionKey fetched from request header for shopify - SessionKey: " + sessionKey)
		flow.Request.CustomParameters["sessionKey"] = sessionKey
		logger.Debug("SessionKey added to custom parameters for shopify - SessionKey: " + sessionKey)

		token := services.AuthToken{Flow: flow}
		tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().ShopifyAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
		logger.Debug("TokenValue fetched from request header for shopify - TokenValue: " + tokenValue)
		flow.Request.CustomParameters["jwt-token"] = tokenValue
		logger.Debug("TokenValue added to custom parameters for shopify - TokenValue: " + tokenValue)

		flow.Request.CustomParameters["Macaddress"] = flow.Request.Header.Get("Macaddress")
		logger.Debug("Macaddress fetched from request header for shopify - Macaddress: " + flow.Request.Header.Get("Macaddress"))
		flow.Request.CustomParameters["Ostype"] = flow.Request.Header.Get("Ostype")
		logger.Debug("Ostype fetched from request header for shopify - Ostype: " + flow.Request.Header.Get("Ostype"))
		logger.Debug("Custom parameters for shopify - CustomParameters: %v", flow.Request.CustomParameters)

		logger.Debug("Parsing JWT token for shopify - TokenValue: " + tokenValue)
		jwtToken, err = jwtOperations.ParseJWTToken(tokenValue)

		if jwtToken != nil {
			jwtToken.SessionKey = sessionKey
			uuid, updateUuid = server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
			logger.Debug("JWT token fetched successfully - JWTToken: %v, UUID: %s, UpdateUUID: %v", jwtToken, uuid, updateUuid)
		} else {
			uuid, updateUuid = "", false
			logger.Debug("No JWT token found, UUID processing skipped - TokenValue: %s", tokenValue)
		}

		if uuid != "" {
			logger.SetRequestID(uuid)
		}

		logger.Debug("Adding UUID to custom parameters for shopify - UUID: " + uuid)
		flow.Request.CustomParameters["uuid"] = uuid
		logger.Debug("Adding updateUuid to custom parameters for shopify - UpdateUUID: %v", updateUuid)
		flow.Request.CustomParameters["updateUuid"] = updateUuid

		morcuid = flow.Request.Header.Get("MORCUID")
		logger.Debug("MORCUID fetched from request header for shopify and adding to custom parameters - MORCUID: " + morcuid)
		flow.Request.CustomParameters["morcuid"] = morcuid
		logger.Debug("Custom parameters for shopify - CustomParameters: %v", flow.Request.CustomParameters)
	}

	if updateUuid {
		flow.Request.Header.Set("MOUUID", uuid)
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
		logger.Debug("Updated request headers with new UUID - UUID: %s, HeadersUpdated: %v", uuid, map[string]string{
			"MOUUID":           flow.Request.Header.Get("MOUUID"),
			"MOUUID-Set-Value": flow.Request.Header.Get("MOUUID-Set-Value"),
		})
	}

	var rcuid string
	var updateRcuid bool

	rcuid, updateRcuid = server_log_recorder.GetRcuidValue(morcuid)
	if updateRcuid {
		flow.Request.Header.Set("MORCUID", rcuid)
		logger.Debug("Updated request headers with new RCUID - RCUID: %s, HeadersUpdated: %v", rcuid, map[string]string{
			"MORCUID": flow.Request.Header.Get("MORCUID"),
		})
	}
	if err != nil {
		logger.Error("Invalid JWT Access token found in the request - Token: %s, Error: %v", tokenValue, err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		logger.Info("JWT validation failed due to invalid or expired JWT token - ErrorCode: 401")
		logger.Debug("Error context for unauthorized access - ErrorContext: %+v", errContextMap)
		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate

		logger.Info("Applying unauthorized access restriction template for shopify")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)

	} else {
		logger.Info("JWT token validated successfully - Processing %s cycle for user: %s", webCycleType, jwtToken.Email)
		logger.Debug("JWT token details - JWTToken: %v", jwtToken)

		switch webCycleType {
		case "request":
			{
				logger.Info("Request handler flow initiated for shopify")
				logger.Debug("Request handler details - JWTToken: %v", jwtToken)
				requestHandler(flow, jwtToken, jwtToken.AppType.AppName, uuid, rcuid)
			}
		case "response":
			{
				logger.Info("Response handler flow initiated for shopify")
				logger.Debug("Response handler details - JWTToken: %v", jwtToken)
				responseHandler(flow, jwtToken, jwtToken.AppType.AppName, uuid, rcuid)
				logger.Info("Setting UUID cookie in response header for shopify")
				uuidCookieValue := server_log_recorder.SetUuidValue(jwtToken.Email, flow.Request.URL.Host, flow.Request.Header.Get("MOUUID-Set-Value"), flow.Request.Header.Get("MOUUID"))
				if uuidCookieValue != "" {
					flow.Response.Header.Add("Set-Cookie", uuidCookieValue)
					logger.Debug("Added UUID cookie to response header - CookieValue: %s, ResponseHeaders: %+v",
						uuidCookieValue, flow.Response.Header.Get("Set-Cookie"))
				}
			}
		}
	}
	logger.Info("Completed Shopify base controller processing for %s cycle", webCycleType)
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting shopify request handler")
	logger.Debug("Request handler details - JWTToken: %v, RequestHeader: %v", jwtToken, flow.Request.Header)

	switch flowType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyNonPlusFlowKey:
		{
			logger.Info("Shopify non-plus request handler initiated")
			logger.Debug("Shopify non-plus request handler details - JWTToken: %v, RequestHeader: %v", jwtToken, flow.Request.Header)

			logger.Info("Fetching flow configuration for shopify non-plus")
			flowConfig := getApplicationFlowConfigShopifyNonPlus(jwtToken, uuid, rcuid)
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "NonPlus"

			if flowConfig == nil {
				logger.Error("Invalid flow configuration found in the access token for shopify non-plus")
				errContextMap := map[string]string{
					"{ErrorCode}":    "502",
					"{ErrorMessage}": "Internal Server Error",
					"{ErrorBody-1}":  "There are some issues in your configuration.",
					"{ErrorBody-2}":  "Please contact your system administrator.",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				logger.Info("Applying application restricted response handler for shopify-non-plus")
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
			}
			logger.Debug("Flow configuration for shopify non-plus - FlowConfig: %v", flowConfig)
			logger.Info("Checking if CASB and SSO are enabled for shopify non-plus")

			if flowConfig.cloudAccessSecurityBroker && flowConfig.singleSignOn {
				logger.Info("Single Sign On with CASB flow initiated for shopify")
				logger.Debug("Single Sign On with CASB flow details - JWTToken: %v, RequestHeader: %v, Path: %v, Host: %v, Method: %v", jwtToken, flow.Request.Header, flow.Request.URL.Path, flow.Request.URL.Host, flow.Request.Method)

				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					logger.Info("Started the SSO credential Injection flow for shopify")
					logger.Debug("SSO credential Injection flow details - JWTToken: %v, RequestHeader: %v, Path: %v, Host: %v, Method: %v", jwtToken, flow.Request.Header, flow.Request.URL.Path, flow.Request.URL.Host, flow.Request.Method)
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid)
				}
				logger.Info("Started the CASB flow for shopify")
				logger.Debug("CASB flow details - JWTToken: %v, RequestHeader: %v", jwtToken, flow.Request.Header)
				HandleShopifyCASBRequest(flow, jwtToken, uuid, rcuid, appNameForFlow)

			} else if flowConfig.singleSignOn {
				logger.Info("Single Sign On flow initiated for shopify non-plus")
				logger.Debug("Single Sign On flow details - JWTToken: %v, RequestHeader: %v", jwtToken, flow.Request.Header)
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					logger.Info("Started the SSO credential injection flow for shopify non-plus")
					logger.Debug("SSO credential injection request details - URL: %s, Method: %s, Headers: %v", flow.Request.URL.String(), flow.Request.Method, flow.Request.Header)
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid)
				}
			} else if flowConfig.multiStaffLogin && flowConfig.singleSignOn {
				logger.Info("Single Sign On with Multi-Staff flow initiated for shopify non-plus")
				logger.Debug("Multi-Staff SSO flow details - JWTToken: %v, RequestHeader: %v", jwtToken, flow.Request.Header)
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					logger.Info("Started the SSO credential injection flow for multi-staff shopify non-plus")
					logger.Debug("Multi-staff SSO credential injection request details - URL: %s, Method: %s, Headers: %v", flow.Request.URL.String(), flow.Request.Method, flow.Request.Header)
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid)
				}
			} else {
				logger.Error("Invalid flow configuration found for shopify non-plus - FlowConfig: %v, FlowType: %s", flowConfig, flowType)

				errContextMap := map[string]string{
					"{ErrorCode}":    "401",
					"{ErrorMessage}": "Un-Authorized Access",
					"{ErrorBody-1}":  "Access to this resource denied due to un-authorized request!",
					"{ErrorBody-2}":  "",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				logger.Info("Applying unauthorized access restriction for invalid flow configuration for shopify non-plus")
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ShopifyPlusFlowKey:
		{
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "Plus"
			logger.Info("Shopify plus flow initiated")
			logger.Debug("Shopify plus flow details - FlowType: %s, RequestHeader: %v, URL: %s", flowType, flow.Request.Header, flow.Request.URL.Path)
			if strings.HasPrefix(flow.Request.URL.Path, "/saml/consume/organization/") {
				logger.Info("SAML Request Modifier flow initiated for shopify plus")
				logger.Debug("SAML request details - URL: %s, Path: %s, Headers: %v", flow.Request.URL.String(), flow.Request.URL.Path, flow.Request.Header)
				SamlRequestModifier(flow, uuid, rcuid, appNameForFlow)
			}
			logger.Info("CASB flow initiated for shopify plus")
			logger.Debug("CASB flow details - FlowType: %s, RequestHeader: %v", flowType, flow.Request.Header)
			HandleShopifyCASBRequest(flow, jwtToken, uuid, rcuid, appNameForFlow)
		}
	}

}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting shopify response handler")
	logger.Debug("Response handler details - JWTToken: %v, FlowType: %s", jwtToken, flowType)
	switch flowType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyNonPlusFlowKey:
		{
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "NonPlus"
			logger.Info("Shopify non-plus response flow initiated")
			logger.Debug("Shopify non-plus response flow details - FlowType: %s, ResponseHeader: %v", flowType, flow.Response.Header)

			logger.Info("Fetching flow configuration for shopify non-plus")
			flowConfig := getApplicationFlowConfigShopifyNonPlus(jwtToken, uuid, rcuid)
			logger.Debug("Flow configuration for shopify non-plus - FlowConfig: %v", flowConfig)

			if flowConfig == nil {
				logger.Error("Invalid flow configuration found in the access token for shopify non-plus response")
				errContextMap := map[string]string{
					"{ErrorCode}":    "502",
					"{ErrorMessage}": "Internal Server Error",
					"{ErrorBody-1}":  "There are some issues in your configuration.",
					"{ErrorBody-2}":  "Please contact your system administrator.",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				logger.Info("Applying application restricted response handler for configuration error")
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)

			} else if flowConfig.cloudAccessSecurityBroker {
				logger.Info("Started the CASB response flow for shopify non-plus")
				logger.Debug("CASB response flow details - FlowConfig: %v, ResponseStatus: %d", flowConfig, flow.Response.StatusCode)
				HandleShopifyCASBResponse(flow, jwtToken, uuid, rcuid, appNameForFlow)
			} else if flowConfig.singleSignOn || flowConfig.multiStaffLogin {
				logger.Debug("SSO or Multi-Staff response flow - no additional processing required")
				// Do nothing in this case
			} else {
				logger.Error("Invalid flow configuration found in response handler - FlowConfig: %v, FlowType: %s", flowConfig, flowType)

				errContextMap := map[string]string{
					"{ErrorCode}":    "401",
					"{ErrorMessage}": "Un-Authorized Access",
					"{ErrorBody-1}":  "Access to this resource denied due to un-authorized request!",
					"{ErrorBody-2}":  "",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				logger.Info("Applying unauthorized access restriction for invalid response flow configuration")
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ShopifyPlusFlowKey:
		{
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "Plus"
			logger.Info("Started the CASB response flow for shopify plus")
			logger.Debug("Shopify plus CASB response flow details - FlowType: %s, ResponseHeader: %v", flowType, flow.Response.Header)
			HandleShopifyCASBResponse(flow, jwtToken, uuid, rcuid, appNameForFlow)
		}
	}
	logger.Info("Completed shopify response handler processing")
}
