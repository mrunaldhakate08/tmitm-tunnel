package serverConfig

import (
	"fmt"
	"github.com/golang/groupcache/lru"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
)

func LoadCertificateConfig(config *Config) *cert.CertStore {
	l, err := cert.NewPathLoader(config.CertPath)
	if err != nil {
		fmt.Println(err)

	}
	ca, err := cert.NewCertStore(l)
	if err != nil {
		fmt.Println(err)
	}

	go clearLruCachePeriodically(ca.Cache)

	return ca
}

func clearLruCachePeriodically(cache *lru.Cache) {
	cache.Clear()
}
