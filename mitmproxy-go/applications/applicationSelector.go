package applications

import (
	"fmt"
	deafult_application "mitmproxy-go/applications/default_application"
	"mitmproxy-go/applications/shopify"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ApplicationSelectorRequest(flow *proxy.Flow) {

	applicationType := getApplicationType(flow.Request.URL.Host)
	fmt.Println("applicationType: ", applicationType)
	switch applicationType {
	case "shopify":
		{
			shopify.RequestModifier(flow)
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
	case "shopify":
		{
			shopify.ResponseModifier(flow)
		}
	default:
		{
			deafult_application.ResponseModifier(flow)
		}
	}
}
