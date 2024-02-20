package applications

import (
	"mitmproxy-go/applications/atlassian"
	deafult_application "mitmproxy-go/applications/default_application"
	"mitmproxy-go/applications/shopify"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ApplicationSelectorRequest(flow *proxy.Flow) {

	applicationType := getApplicationType(flow.Request.URL.Host)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyAppKey:
		{
			shopify.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AtlassianAppKey:
		{
			atlassian.RequestModifier(flow)
		}
	default:
		{
			deafult_application.RequestModifier(flow)
		}
	}
}

func ApplicationSelectorResponse(flow *proxy.Flow) {

	applicationType := getApplicationType(flow.Request.URL.Host)

	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyAppKey:
		{
			shopify.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AtlassianAppKey:
		{
			atlassian.ResponseModifier(flow)
		}
	default:
		{
			deafult_application.ResponseModifier(flow)
		}
	}
}
