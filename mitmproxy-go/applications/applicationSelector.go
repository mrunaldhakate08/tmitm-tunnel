package applications

import "mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"

func ApplicationSelectorRequest(flow *proxy.Flow) {

	applicationType := getApplicationType(flow.Request.URL.Host)

	switch applicationType {

	}
}

func ApplicationSelectorResponse(flow *proxy.Flow) {

	applicationType := getApplicationType(flow.Request.URL.Host)

	switch applicationType {
	case "shopify":
		{

		}

	}
}
