package odoo

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/utility"
	"strings"
)

func loginCondition(flow *proxy.Flow) bool {
	if strings.HasPrefix(flow.Request.URL.Path, "/miniorange-saml-sp/acs") {
		return true
	}
	return false
}

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/odoo"
	packageName = "odoo"
	casbAppName = "odoo"
)
