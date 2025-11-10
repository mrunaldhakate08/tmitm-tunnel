package envConfig

import (
	"log"

	"github.com/spf13/viper"
)

var staticEnv *StaticEnv

type StaticEnv struct {
	ShopifyNonPlusFlowKey                string `mapstructure:"shopifyNonPlusFlowKey"`
	ShopifyPlusFlowKey                   string `mapstructure:"shopifyPlusFlowKey"`
	GoogleAppKey                         string `mapstructure:"googleAppKey"`
	ShopifyAppKey                        string `mapstructure:"shopifyAppKey"`
	AtlassianAppKey                      string `mapstructure:"atlassianAppKey"`
	Office365AppKey                      string `mapstructure:"office365AppKey"`
	SlackAppKey                          string `mapstructure:"slackAppKey"`
	GithubAppKey                         string `mapstructure:"githubAppKey"`
	DropboxAppKey                        string `mapstructure:"dropboxAppKey"`
	AsanaAppKey                          string `mapstructure:"asanaAppKey"`
	FigmaAppKey                          string `mapstructure:"figmaAppKey"`
	ValgenesisAppKey                     string `mapstructure:"valgenesisAppKey"`
	WrikeAppKey                          string `mapstructure:"wrikeAppKey"`
	ZohoAppKey                           string `mapstructure:"zohoAppKey"`
	Office365AccessTokenKey              string `mapstructure:"office365AccessTokenKey"`
	GithubAccessTokenKey                 string `mapstructure:"githubAccessTokenKey"`
	ValgenesisAccessTokenKey             string `mapstructure:"valgenesisAccessTokenKey"`
	FeatureNameKeyCasb                   string `mapstructure:"featureNameKeyCasb"`
	FeatureNameKeyMultiStaff             string `mapstructure:"featureNameKeyMultiStaff"`
	FeatureNameKeySso                    string `mapstructure:"featureNameKeySso"`
	ShopifyAccessTokenKey                string `mapstructure:"shopifyAccessTokenKey"`
	AtlassianAccessTokenKey              string `mapstructure:"atlassianAccessTokenKey"`
	GoogleAccessTokenKey                 string `mapstructure:"googleAccessTokenKey"`
	DropboxAccessTokenKey                string `mapstructure:"dropboxAccessTokenKey"`
	SlackAccessTokenKey                  string `mapstructure:"slackAccessTokenKey"`
	AsanaAccessTokenKey                  string `mapstructure:"asanaAccessTokenKey"`
	FigmaAccessTokenKey                  string `mapstructure:"figmaAccessTokenKey"`
	WrikeAccessTokenKey                  string `mapstructure:"wrikeAccessTokenKey"`
	ZohoAccessTokenKey                   string `mapstructure:"zohoAccessTokenKey"`
	ServerOperationsId                   string `mapstructure:"serverOperationsId"`
	ServerOperationName                  string `mapstructure:"serverOperationName"`
	InvalidTokenUuid                     string `mapstructure:"invalidTokenUuid"`
	EncryptionMechanismXor               string `mapstructure:"encryptionMechanismXor"`
	EncryptionMechanismRot13             string `mapstructure:"encryptionMechanismRot13"`
	EncryptionMechanismDynamicRotEncrypt string `mapstructure:"encryptionMechanismDynamicRotEncrypt"`
	ShopifyNonPlusSessionsCollectionName string `mapstructure:"shopifyNonPlusSessionsCollectionName"`
	ShopifyPlusSessionsCollectionName    string `mapstructure:"shopifyPlusSessionsCollectionName"`
}

func RetrieveStaticEnvConfig() *StaticEnv {
	if staticEnv == nil {
		staticEnv = &StaticEnv{}
		err := viper.UnmarshalKey("staticEnv", staticEnv)
		if err != nil {
			log.Println("Error reading auth config")
		}
	}
	return staticEnv
}
