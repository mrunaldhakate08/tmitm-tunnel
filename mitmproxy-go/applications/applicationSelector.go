package applications

import "mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"

func ApplicationSelector(flow *proxy.Flow) {

	applicationType := getApplicationType(flow.Request.URL.Host)

	switch applicationType {

	}
}
