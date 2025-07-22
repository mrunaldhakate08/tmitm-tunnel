package shopify

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	loggerUtility "mitmproxy-go/loggerComponents/loggerUtility"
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
	funcName := "BaseControllerShopify(flow *proxy.Flow, webCycleType string)"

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

	if flow.Request.CustomParameters != nil {
		sessionKey = flow.Request.CustomParameters["sessionKey"].(string)
		tokenValue = flow.Request.CustomParameters["jwt-token"].(string)
		flow.Request.Header.Set("Macaddress", flow.Request.CustomParameters["Macaddress"].(string))
		flow.Request.Header.Set("Ostype", flow.Request.CustomParameters["Ostype"].(string))
		jwtToken, err = jwtOperations.ParseJWTToken(tokenValue)
		if jwtToken != nil {
			jwtToken.SessionKey = sessionKey
			uuid, updateUuid = flow.Request.CustomParameters["uuid"].(string), flow.Request.CustomParameters["updateUuid"].(bool)
		} else {
			uuid, updateUuid = "", false
		}

		morcuid = flow.Request.CustomParameters["morcuid"].(string)

	} else {
		flow.Request.CustomParameters = make(map[string]interface{})
		sessionKey = flow.Request.Header.Get("mo-x-session-key")
		flow.Request.CustomParameters["sessionKey"] = sessionKey

		token := services.AuthToken{Flow: flow}
		tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().ShopifyAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
		flow.Request.CustomParameters["jwt-token"] = tokenValue

		flow.Request.CustomParameters["Macaddress"] = flow.Request.Header.Get("Macaddress")
		flow.Request.CustomParameters["Ostype"] = flow.Request.Header.Get("Ostype")

		jwtToken, err = jwtOperations.ParseJWTToken(tokenValue)

		if jwtToken != nil {
			jwtToken.SessionKey = sessionKey
			uuid, updateUuid = server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
		} else {
			uuid, updateUuid = "", false
		}
		flow.Request.CustomParameters["uuid"] = uuid
		flow.Request.CustomParameters["updateUuid"] = updateUuid

		morcuid = flow.Request.Header.Get("MORCUID")
		flow.Request.CustomParameters["morcuid"] = morcuid
	}

	if updateUuid {
		flow.Request.Header.Set("MOUUID", uuid)
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
	}

	var rcuid string
	var updateRcuid bool

	rcuid, updateRcuid = server_log_recorder.GetRcuidValue(morcuid)
	if updateRcuid {
		flow.Request.Header.Set("MORCUID", rcuid)
	}
	if err != nil {

		go server_log_recorder.WriteErrorLog(casbAppName, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"jwtToken": jwtToken,
		}, err.Error(), "Invalid JWT Access token found in the request.")

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)

	} else {

		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken, jwtToken.AppType.AppName, uuid, rcuid)
			}
		case "response":
			{
				responseHandler(flow, jwtToken, jwtToken.AppType.AppName, uuid, rcuid)
				uuidCookieValue := server_log_recorder.SetUuidValue(jwtToken.Email, flow.Request.URL.Host, flow.Request.Header.Get("MOUUID-Set-Value"), flow.Request.Header.Get("MOUUID"))
				if uuidCookieValue != "" {
					flow.Response.Header.Add("Set-Cookie", uuidCookieValue)
				}
			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string, uuid string, rcuid string) {
	funcName := "func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string, uuid string, rcuid string)"
	switch flowType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyNonPlusFlowKey:
		{
			flowConfig := getApplicationFlowConfigShopifyNonPlus(jwtToken, uuid, rcuid)
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "NonPlus"

			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Request") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":      "request",
					"flowType":   flowType,
					"flowConfig": flowConfig,
				}, "Shopify non-plus Request flow initiated.")
			}
			if flowConfig == nil {
				errContextMap := map[string]string{
					"{ErrorCode}":    "502",
					"{ErrorMessage}": "Internal Server Error",
					"{ErrorBody-1}":  "There are some issues in your configuration.",
					"{ErrorBody-2}":  "Please contact your system administrator.",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)

				go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":      "request",
					"flowType":   flowType,
					"flowConfig": flowConfig,
				}, "Invalid flow configuration found in the access token.", "Misconfigurations found on the Reverse Proxy Server.")

			}
			if flowConfig.cloudAccessSecurityBroker && flowConfig.singleSignOn {
				if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Casb") && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Sso") {
					go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
						"cycle":      "request",
						"flowType":   flowType,
						"flowConfig": flowConfig,
					}, "Single Sign On with CASB flow initiated.")
				}
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Sso") {
						go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
							"cycle":      "request",
							"flowType":   flowType,
							"flowConfig": flowConfig,
						}, "Started the SSO credential Injection flow.")
					}
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid, appNameForFlow)
				}
				if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Casb") {
					go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
						"cycle":      "request",
						"flowType":   flowType,
						"flowConfig": flowConfig,
					}, "Started the CASB flow.")
				}
				HandleShopifyCASBRequest(flow, jwtToken, uuid, rcuid, appNameForFlow)

			} else if flowConfig.singleSignOn {
				if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Sso") {
					go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
						"cycle":      "request",
						"flowType":   flowType,
						"flowConfig": flowConfig,
					}, "Single Sign On flow initiated.")
				}
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Sso") {
						go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
							"cycle":      "request",
							"flowType":   flowType,
							"flowConfig": flowConfig,
						}, "Started the SSO credential Injection flow.")
					}
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid, appNameForFlow)
				}
			} else if flowConfig.multiStaffLogin && flowConfig.singleSignOn {
				if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Sso") && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "MultiStaff") {
					go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
						"cycle":      "request",
						"flowType":   flowType,
						"flowConfig": flowConfig,
					}, "Single Sign On with Multi-Staff flow initiated.")
				}
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Sso") {
						go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
							"cycle":      "request",
							"flowType":   flowType,
							"flowConfig": flowConfig,
						}, "Started the SSO credential Injection flow.")
					}
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid, appNameForFlow)
				}
			} else {
				go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":      "request",
					"flowType":   flowType,
					"flowConfig": flowConfig,
				}, "Invalid flow configuration found in the access token.", "Invalid flow combination found.")

				errContextMap := map[string]string{
					"{ErrorCode}":    "401",
					"{ErrorMessage}": "Un-Authorized Access",
					"{ErrorBody-1}":  "Access to this resource denied due to un-authorized request!",
					"{ErrorBody-2}":  "",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ShopifyPlusFlowKey:
		{
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "Plus"
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Request") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":    "request",
					"flowType": flowType,
				}, "Shopify plus flow initiated.")
			}
			if strings.HasPrefix(flow.Request.URL.Path, "/saml/consume/organization/") {
				if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
					go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
						"cycle":    "request",
						"flowType": flowType,
					}, "Saml Request Modifier flow initiated.")
				}
				SamlRequestModifier(flow, uuid, rcuid, appNameForFlow)
			}
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Casb") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":    "request",
					"flowType": flowType,
				}, "CASB flow initiated.")
			}
			HandleShopifyCASBRequest(flow, jwtToken, uuid, rcuid, appNameForFlow)
		}
	}

}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string, uuid string, rcuid string) {
	funcName := "func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string, uuid string, rcuid string)"
	switch flowType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyNonPlusFlowKey:
		{
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "NonPlus"
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Response") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":    "response",
					"flowType": flowType,
				}, "Shopify non-plus response flow initiated.")
			}
			flowConfig := getApplicationFlowConfigShopifyNonPlus(jwtToken, uuid, rcuid)
			if flowConfig == nil {
				errContextMap := map[string]string{
					"{ErrorCode}":    "502",
					"{ErrorMessage}": "Internal Server Error",
					"{ErrorBody-1}":  "There are some issues in your configuration.",
					"{ErrorBody-2}":  "Please contact your system administrator.",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)

				go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":      "response",
					"flowType":   flowType,
					"flowConfig": flowConfig,
				}, "Invalid flow configuration found in the access token.", "Misconfigurations found on the Reverse Proxy Server.")

			} else if flowConfig.cloudAccessSecurityBroker {
				if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Casb") {
					go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
						"cycle":      "response",
						"flowType":   flowType,
						"flowConfig": flowConfig,
					}, "Started the CASB flow.")
				}
				HandleShopifyCASBResponse(flow, jwtToken, uuid, rcuid, appNameForFlow)
			} else if flowConfig.singleSignOn || flowConfig.multiStaffLogin {
				// Do nothing in this case
			} else {

				go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":      "response",
					"flowType":   flowType,
					"flowConfig": flowConfig,
				}, "Invalid flow configuration found in the access token.", "Invalid flow combintaion found.")

				errContextMap := map[string]string{
					"{ErrorCode}":    "401",
					"{ErrorMessage}": "Un-Authorized Access",
					"{ErrorBody-1}":  "Access to this resource denied due to un-authorized request!",
					"{ErrorBody-2}":  "",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ShopifyPlusFlowKey:
		{
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "Plus"
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Casb") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
					"cycle":    "response",
					"flowType": flowType,
				}, "Started the CASB flow.")
			}
			HandleShopifyCASBResponse(flow, jwtToken, uuid, rcuid, appNameForFlow)
		}
	}

}
