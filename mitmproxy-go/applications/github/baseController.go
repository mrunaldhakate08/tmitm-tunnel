package github

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
)

func BaseControllerGithub(flow *proxy.Flow, webCycleType string) {

	tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().GithubAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	var uuid string
	var updateUuid bool

	if jwtToken != nil {
		uuid, updateUuid = server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
	} else {
		uuid, updateUuid = "", false
	}

	if updateUuid {
		flow.Request.Header.Set("MOUUID", uuid)
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
	}

	var rcuid string
	var updateRcuid bool

	rcuid, updateRcuid = server_log_recorder.GetRcuidValue(flow.Request.Header.Get("MORCUID"))
	if updateRcuid {
		flow.Request.Header.Set("MORCUID", rcuid)
	}

	if err != nil {
		jwtToken = nil
		fmt.Println("JWt error: ", err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().GithubAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
	} else {
		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken, uuid, rcuid)
			}
		case "response":
			{
				responseHandler(flow, jwtToken, uuid, rcuid)
			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	if loginCondition(flow) {
		SamlRequestModifier(flow, uuid, rcuid)
	}
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
}
