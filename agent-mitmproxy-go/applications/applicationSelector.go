package applications

import (
	"agent-mitmproxy-go/applications/commonApplicationUtiltiy/applicationDomainSelectorUtility"
	deafult_application "agent-mitmproxy-go/applications/default_application"
	"agent-mitmproxy-go/applications/google"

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
	default:
		{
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
	default:
		{
			deafult_application.ResponseModifier(flow)
		}
	}
}
