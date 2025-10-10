package applications

import (
	"agent-mitmproxy-go/applications/commonApplicationUtiltiy/applicationDomainSelectorUtility"
	deafult_application "agent-mitmproxy-go/applications/default_application"
	"agent-mitmproxy-go/applications/google"
	"agent-mitmproxy-go/applications/odoo"
	"agent-mitmproxy-go/applications/office365"
	"agent-mitmproxy-go/applications/valgenesis"
	"agent-mitmproxy-go/applications/wrike"

	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ApplicationSelectorRequest(flow *proxy.Flow) {

	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			office365.RequestModifier(flow)
		}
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
			deafult_application.RequestModifier(flow)
		}
	}
}

func ApplicationSelectorResponse(flow *proxy.Flow) {

	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)

	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			office365.ResponseModifier(flow)
		}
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
			deafult_application.ResponseModifier(flow)
		}
	}
}
