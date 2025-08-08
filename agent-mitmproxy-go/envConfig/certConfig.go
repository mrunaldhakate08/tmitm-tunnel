package envConfig

var certConfig *CertConfig

var (
	CertificateAuthorityPath = ""
)

type CertConfig struct {
	CertificateAuthorityPath string `mapstructure:"caFolderPath"`
}

// RetrieveCertConfig returns the globally configured cert configuration
func RetrieveCertConfig() *CertConfig {
	return certConfig
}

func init() {
	// Initialize the global certConfig with ldflags values
	certConfig = &CertConfig{
		CertificateAuthorityPath: CertificateAuthorityPath,
	}
}
