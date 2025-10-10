package envConfig

var staticEnv *StaticEnv

var (
	Office365AppKey                      = ""
	GoogleAppKey                         = ""
	ValgenesisAppKey                     = ""
	WrikeAppKey                          = ""
	OdooAppKey                           = ""
	FeatureNameKeyCasb                   = ""
	AccessTokenKey                       = ""
	ServerOperationsId                   = ""
	ServerOperationName                  = ""
	InvalidTokenUuid                     = ""
	EncryptionMechanismXor               = ""
	EncryptionMechanismRot13             = ""
	EncryptionMechanismDynamicRotEncrypt = ""
)

type StaticEnv struct {
	Office365AppKey                      string `mapstructure:"office365AppKey"`
	GoogleAppKey                         string `mapstructure:"googleAppKey"`
	ValgenesisAppKey                     string `mapstructure:"valgenesisAppKey"`
	WrikeAppKey                          string `mapstructure:"wrikeAppKey"`
	OdooAppKey                           string `mapstructure:"odooAppKey"`
	FeatureNameKeyCasb                   string `mapstructure:"featureNameKeyCasb"`
	AccessTokenKey                       string `mapstructure:"accessTokenKey"`
	ServerOperationsId                   string `mapstructure:"serverOperationsId"`
	ServerOperationName                  string `mapstructure:"serverOperationName"`
	InvalidTokenUuid                     string `mapstructure:"invalidTokenUuid"`
	EncryptionMechanismXor               string `mapstructure:"encryptionMechanismXor"`
	EncryptionMechanismRot13             string `mapstructure:"encryptionMechanismRot13"`
	EncryptionMechanismDynamicRotEncrypt string `mapstructure:"encryptionMechanismDynamicRotEncrypt"`
}

// RetrieveStaticEnvConfig returns the globally configured static environment configuration
func RetrieveStaticEnvConfig() *StaticEnv {
	return staticEnv
}

func init() {
	// Initialize the global staticEnv with ldflags values
	staticEnv = &StaticEnv{
		Office365AppKey:                      Office365AppKey,
		GoogleAppKey:                         GoogleAppKey,
		ValgenesisAppKey:                     ValgenesisAppKey,
		WrikeAppKey:                          WrikeAppKey,
		OdooAppKey:                           OdooAppKey,
		FeatureNameKeyCasb:                   FeatureNameKeyCasb,
		AccessTokenKey:                       AccessTokenKey,
		ServerOperationsId:                   ServerOperationsId,
		ServerOperationName:                  ServerOperationName,
		InvalidTokenUuid:                     InvalidTokenUuid,
		EncryptionMechanismXor:               EncryptionMechanismXor,
		EncryptionMechanismRot13:             EncryptionMechanismRot13,
		EncryptionMechanismDynamicRotEncrypt: EncryptionMechanismDynamicRotEncrypt,
	}
}
