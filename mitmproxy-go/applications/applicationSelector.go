package applications

import (
	"mitmproxy-go/applications/asana"
	"mitmproxy-go/applications/atlassian"
	"mitmproxy-go/applications/commonApplicationUtiltiy/applicationDomainSelectorUtility"
	deafult_application "mitmproxy-go/applications/default_application"
	"mitmproxy-go/applications/dropbox"
	"mitmproxy-go/applications/figma"
	"mitmproxy-go/applications/github"
	"mitmproxy-go/applications/google"
	"mitmproxy-go/applications/office365"
	"mitmproxy-go/applications/shopify"
	"mitmproxy-go/applications/slack"
	"mitmproxy-go/applications/valgenesis"
	"mitmproxy-go/applications/wrike"
	"mitmproxy-go/applications/zoho"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ApplicationSelectorRequest(flow *proxy.Flow) {
	logger.Info("Starting application selector for request processing, URL: %s", flow.Request.URL.String())
	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)
	logger.Debug("Host: %s, Application type - %s", flow.Request.URL.Host, applicationType)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyAppKey:
		{
			shopify.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AtlassianAppKey:
		{
			atlassian.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			office365.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			google.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().SlackAppKey:
		{
			slack.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GithubAppKey:
		{
			github.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AsanaAppKey:
		{
			asana.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().DropboxAppKey:
		{
			dropbox.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().FigmaAppKey:
		{
			figma.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey:
		{
			valgenesis.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().WrikeAppKey:
		{
			wrike.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ZohoAppKey:
		{
			zoho.RequestModifier(flow)
		}
	default:
		{
			logger.Debug("No application selected, checking for access auth header")
			if flow.Request.Header.Get("mo-access-auth") == "" {
				logger.Debug("No access auth header found, closing connection")
				flow.ConnContext.ClientConn.Conn.Close()
				flow.ConnContext.ServerConn.Conn.Close()
			}

			deafult_application.RequestModifier(flow)
		}
	}
}

func ApplicationSelectorResponse(flow *proxy.Flow) {
	logger.Info("Starting application selector for response processing, URL: %s", flow.Request.URL.String())

	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)
	logger.Debug("Host: %s, Application type - %s", flow.Request.URL.Host, applicationType)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyAppKey:
		{
			shopify.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AtlassianAppKey:
		{
			atlassian.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			office365.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			google.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().SlackAppKey:
		{
			slack.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GithubAppKey:
		{
			github.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AsanaAppKey:
		{
			asana.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().DropboxAppKey:
		{
			dropbox.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().FigmaAppKey:
		{
			figma.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey:
		{
			valgenesis.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().WrikeAppKey:
		{
			wrike.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ZohoAppKey:
		{
			zoho.ResponseModifier(flow)
		}
	default:
		{
			logger.Debug("No application selected, checking for access auth header")
			if flow.Request.Header.Get("mo-access-auth") == "" {
				logger.Debug("No access auth header found, closing connection")
				flow.ConnContext.ClientConn.Conn.Close()
				flow.ConnContext.ServerConn.Conn.Close()
			}
			deafult_application.ResponseModifier(flow)
		}
	}
}
