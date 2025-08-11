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
	"mitmproxy-go/applications/zoho"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ApplicationSelectorRequest(flow *proxy.Flow) {
	logger.Info("Starting application selector for request processing")
	logger.Debug("Request details - Host: %s", flow.Request.URL.Host)
	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)
	logger.Debug("Application type - %s", applicationType)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyAppKey:
		{
			logger.Debug("Shopify application detected")
			shopify.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AtlassianAppKey:
		{
			logger.Debug("Atlassian application detected")
			atlassian.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			logger.Debug("Office365 application detected")
			office365.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			logger.Debug("Google application detected")
			google.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().SlackAppKey:
		{
			logger.Debug("Slack application detected")
			slack.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GithubAppKey:
		{
			logger.Debug("Github application detected")
			github.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AsanaAppKey:
		{
			logger.Debug("Asana application detected")
			asana.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().DropboxAppKey:
		{
			logger.Debug("Dropbox application detected")
			dropbox.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().FigmaAppKey:
		{
			logger.Debug("Figma application detected")
			figma.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey:
		{
			logger.Debug("Valgenesis application detected")
			valgenesis.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ZohoAppKey:
		{
			logger.Debug("Zoho application detected")
			zoho.RequestModifier(flow)
		}
	default:
		{
			logger.Debug("No application detected, checking for access auth header")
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
	logger.Info("Starting application selector for response processing")
	logger.Debug("Response details - Host: %s", flow.Request.URL.Host)
	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)
	logger.Debug("Application type - %s", applicationType)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyAppKey:
		{
			logger.Debug("Shopify application detected")
			shopify.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AtlassianAppKey:
		{
			logger.Debug("Atlassian application detected")
			atlassian.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			logger.Debug("Office365 application detected")
			office365.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			logger.Debug("Google application detected")
			google.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().SlackAppKey:
		{
			logger.Debug("Slack application detected")
			slack.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GithubAppKey:
		{
			logger.Debug("Github application detected")
			github.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AsanaAppKey:
		{
			logger.Debug("Asana application detected")
			asana.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().DropboxAppKey:
		{
			logger.Debug("Dropbox application detected")
			dropbox.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().FigmaAppKey:
		{
			logger.Debug("Figma application detected")
			figma.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey:
		{
			logger.Debug("Valgenesis application detected")
			valgenesis.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ZohoAppKey:
		{
			logger.Debug("Zoho application detected")
			zoho.ResponseModifier(flow)
		}
	default:
		{
			logger.Debug("No application detected, checking for access auth header")
			if flow.Request.Header.Get("mo-access-auth") == "" {
				logger.Debug("No access auth header found, closing connection")
				flow.ConnContext.ClientConn.Conn.Close()
				flow.ConnContext.ServerConn.Conn.Close()
			}
			deafult_application.ResponseModifier(flow)
		}
	}
}
