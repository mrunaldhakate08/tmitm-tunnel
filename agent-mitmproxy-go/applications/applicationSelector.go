package applications

import (
	"agent-mitmproxy-go/applications/commonApplicationUtiltiy/applicationDomainSelectorUtility"
	deafult_application "agent-mitmproxy-go/applications/default_application"
	"agent-mitmproxy-go/applications/google"
	"agent-mitmproxy-go/applications/odoo"
	"agent-mitmproxy-go/applications/valgenesis"
	"agent-mitmproxy-go/applications/wrike"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/services"
	"strings"

	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ApplicationSelectorRequest(flow *proxy.Flow) {

	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			google.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey:
		{
			valgenesis.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().WrikeAppKey:
		{
			wrike.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().OdooAppKey:
		{
			odoo.RequestModifier(flow)
		}
	default:
		{
			token := services.AuthToken{Flow: flow, SessionKey: flow.Request.Header.Get("mo-x-session-key")}
			tokenValue := token.GetTokenValue(envConfig.AccessTokenKey+"-"+strings.ToUpper(envConfig.RetrieveStaticEnvConfig().OdooAppKey), envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
			jwtToken, _ := jwtOperations.ParseJWTToken(tokenValue)
			if jwtToken.CasbApplication == envConfig.RetrieveStaticEnvConfig().OdooAppKey {
				odoo.RequestModifier(flow)
			}
			deafult_application.RequestModifier(flow)
		}
	}
}

func ApplicationSelectorResponse(flow *proxy.Flow) {

	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)

	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			google.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey:
		{
			valgenesis.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().WrikeAppKey:
		{
			wrike.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().OdooAppKey:
		{
			odoo.ResponseModifier(flow)
		}
	default:
		{
			token := services.AuthToken{Flow: flow, SessionKey: flow.Request.Header.Get("mo-x-session-key")}
			tokenValue := token.GetTokenValue(envConfig.AccessTokenKey+"-"+strings.ToUpper(envConfig.RetrieveStaticEnvConfig().OdooAppKey), envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
			jwtToken, _ := jwtOperations.ParseJWTToken(tokenValue)
			if jwtToken.CasbApplication == envConfig.RetrieveStaticEnvConfig().OdooAppKey {
				odoo.RequestModifier(flow)
			}

			deafult_application.ResponseModifier(flow)
		}
	}
}
