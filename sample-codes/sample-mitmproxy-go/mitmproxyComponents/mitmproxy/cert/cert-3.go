package cert

//
//import (
//	"bytes"
//	"crypto"
//	"crypto/ecdsa"
//	"crypto/rand"
//	"crypto/rsa"
//	"crypto/sha256"
//	"crypto/tls"
//	"crypto/x509"
//	"crypto/x509/pkix"
//	"encoding/pem"
//	"errors"
//	"fmt"
//	"math/big"
//	"net"
//	"os"
//	"path/filepath"
//	"strings"
//	"sync"
//	"time"
//
//	"github.com/golang/groupcache/lru"
//	"github.com/golang/groupcache/singleflight"
//	log "github.com/sirupsen/logrus"
//)
//
//const (
//	CAExpiry   = 10 * 365 * 24 * time.Hour
//	CertExpiry = 365 * 24 * time.Hour
//)
//
//var (
//	DefaultDHParams = []byte(`-----BEGIN DH PARAMETERS-----
//MIICCAKCAgEAyT6LzpwVFS3gryIo29J5icvgxCnCebcdSe/NHMkD8dKJf8suFCg3
//O2+dguLakSVif/t6dhImxInJk230HmfC8q93hdcg/j8rLGJYDKu3ik6H//BAHKIv
//j5O9yjU3rXCfmVJQic2Nne39sg3CreAepEts2TvYHhVv3TEAzEqCtOuTjgDv0ntJ
//Gwpj+BJBRQGG9NvprX1YGJ7WOFBP/hWU7d6tgvE6Xa7T/u9QIKpYHMIkcN/l3ZFB
//chZEqVlyrcngtSXCROTPcDOQ6Q8QzhaBJS+Z6rcsd7X+haiQqvoFcmaJ08Ks6LQC
//ZIL2EtYJw8V8z7C0igVEBIADZBI6OTbuuhDwRw//zU1uq52Oc48CIZlGxTYG/Evq
//o9EWAXUYVzWkDSTeBH1r4z/qLPE2cnhtMxbFxuvK53jGB0emy2y1Ei6IhKshJ5qX
//IB/aE7SSHyQ3MDHHkCmQJCsOd4Mo26YX61NZ+n501XjqpCBQ2+DfZCBh8Va2wDyv
//A2Ryg9SUz8j0AXViRNMJgJrr446yro/FuJZwnQcO3WQnXeqSBnURqKjmqkeFP+d8
//6mk2tqJaY507lRNqtGlLnj7f5RNoBFJDCLBNurVgfvq9TCVWKDIFD4vZRjCrnl6I
//rD693XKIHUCWOjMh1if6omGXKHH40QuME2gNa50+YPn1iYDl88uDbbMCAQI=
//-----END DH PARAMETERS-----`)
//)
//
//type Cert struct {
//	*x509.Certificate
//	PublicKey crypto.PublicKey
//}
//
//func (c *Cert) Fingerprint() []byte {
//	sum := sha256.Sum256(c.Raw)
//	return sum[:]
//}
//
//func (c *Cert) HasExpired() bool {
//	return time.Now().After(c.NotAfter)
//}
//
//type CertStore struct {
//	mu                sync.Mutex
//	defaultPrivateKey *rsa.PrivateKey
//	defaultCA         *Cert
//	dhParams          []byte
//	cache             *lru.Cache
//	group             *singleflight.Group
//	storeCap          int
//}
//
//type Loader interface {
//	Load() (*rsa.PrivateKey, *x509.Certificate, error)
//}
//
//func NewCertStore(l Loader) (*CertStore, error) {
//	key, cert, err := l.Load()
//	if err != nil {
//		return nil, err
//	}
//
//	return &CertStore{
//		defaultPrivateKey: key,
//		defaultCA:         &Cert{cert, cert.PublicKey},
//		dhParams:          DefaultDHParams,
//		cache:             lru.New(100),
//		group:             new(singleflight.Group),
//		storeCap:          100,
//	}, nil
//}
//
//func CreateCA(organization, commonName string, keySize int) (*rsa.PrivateKey, *Cert, error) {
//	privKey, err := rsa.GenerateKey(rand.Reader, keySize)
//	if err != nil {
//		return nil, nil, err
//	}
//
//	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
//	template := &x509.Certificate{
//		SerialNumber: serial,
//		Subject: pkix.Name{
//			CommonName:   commonName,
//			Organization: []string{organization},
//		},
//		NotBefore:             time.Now().Add(-2 * 24 * time.Hour),
//		NotAfter:              time.Now().Add(CAExpiry),
//		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
//		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
//		BasicConstraintsValid: true,
//		IsCA:                  true,
//		MaxPathLen:            -1,
//	}
//
//	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
//	if err != nil {
//		return nil, nil, err
//	}
//
//	cert, err := x509.ParseCertificate(derBytes)
//	if err != nil {
//		return nil, nil, err
//	}
//
//	return privKey, &Cert{cert, cert.PublicKey}, nil
//}
//
//func (cs *CertStore) GetCert(commonName string, sans []string) (*tls.Certificate, error) {
//	key := certKey(commonName, sans)
//
//	cs.mu.Lock()
//	if val, ok := cs.cache.Get(key); ok {
//		cs.mu.Unlock()
//		log.Debugf("cache hit for cert: %v", key)
//		return val.(*tls.Certificate), nil
//	}
//	cs.mu.Unlock()
//
//	val, err := cs.group.Do(key, func() (interface{}, error) {
//		cert, err := cs.generateCert(commonName, sans)
//		if err != nil {
//			return nil, err
//		}
//
//		tlsCert, err := TLSCertFromCert(cert, cs.defaultPrivateKey)
//		if err != nil {
//			return nil, err
//		}
//
//		cs.mu.Lock()
//		cs.cache.Add(key, &tlsCert)
//		cs.mu.Unlock()
//
//		return &tlsCert, nil
//	})
//
//	if err != nil {
//		return nil, err
//	}
//
//	return val.(*tls.Certificate), nil
//}
//
//func (cs *CertStore) generateCert(commonName string, sans []string) (*Cert, error) {
//	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
//	template := &x509.Certificate{
//		SerialNumber: serial,
//		Subject: pkix.Name{
//			CommonName: commonName,
//		},
//		NotBefore:   time.Now().Add(-2 * time.Hour),
//		NotAfter:    time.Now().Add(CertExpiry),
//		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
//		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
//	}
//
//	if len(sans) > 0 {
//		template.DNSNames = []string{commonName}
//		for _, san := range sans {
//			if ip := net.ParseIP(san); ip != nil {
//				template.IPAddresses = append(template.IPAddresses, ip)
//			} else {
//				template.DNSNames = append(template.DNSNames, san)
//			}
//		}
//	}
//
//	derBytes, err := x509.CreateCertificate(
//		rand.Reader,
//		template,
//		cs.defaultCA.Certificate,
//		&cs.defaultPrivateKey.PublicKey,
//		cs.defaultPrivateKey,
//	)
//	if err != nil {
//		return nil, err
//	}
//
//	cert, err := x509.ParseCertificate(derBytes)
//	if err != nil {
//		return nil, err
//	}
//
//	return &Cert{cert, cert.PublicKey}, nil
//}
//
//func certKey(commonName string, sans []string) string {
//	return fmt.Sprintf("%s|%v", commonName, sans)
//}
//
//type MemoryLoader struct{}
//
//func (m *MemoryLoader) Load() (*rsa.PrivateKey, *x509.Certificate, error) {
//	return CreateCA("miniOrange", "miniOrange CA", 2048)
//}
//
//type PathLoader struct {
//	StorePath string
//}
//
//func NewPathLoader(path string) (*PathLoader, error) {
//	if path == "" {
//		homeDir, err := os.UserHomeDir()
//		if err != nil {
//			return nil, err
//		}
//		path = filepath.Join(homeDir, ".mitmproxy")
//	}
//
//	if !filepath.IsAbs(path) {
//		dir, err := os.Getwd()
//		if err != nil {
//			return nil, err
//		}
//		path = filepath.Join(dir, path)
//	}
//
//	if err := os.MkdirAll(path, 0755); err != nil {
//		return nil, err
//	}
//
//	return &PathLoader{StorePath: path}, nil
//}
//
//func (p *PathLoader) caFile() string {
//	return filepath.Join(p.StorePath, "mitmproxy-ca.pem")
//}
//
//func (p *PathLoader) dhFile() string {
//	return filepath.Join(p.StorePath, "mitmproxy-dhparam.pem")
//}
//
//func (p *PathLoader) Load() (*rsa.PrivateKey, *x509.Certificate, error) {
//	caFile := p.caFile()
//	if _, err := os.Stat(caFile); os.IsNotExist(err) {
//		return nil, nil, errors.New("CA not found")
//	}
//
//	data, err := os.ReadFile(caFile)
//	if err != nil {
//		return nil, nil, err
//	}
//
//	keyDERBlock, data := pem.Decode(data)
//	if keyDERBlock == nil {
//		return nil, nil, fmt.Errorf("no PRIVATE KEY found in %s", caFile)
//	}
//	certDERBlock, _ := pem.Decode(data)
//	if certDERBlock == nil {
//		return nil, nil, fmt.Errorf("no CERTIFICATE found in %s", caFile)
//	}
//
//	var privateKey *rsa.PrivateKey
//	key, err := x509.ParsePKCS8PrivateKey(keyDERBlock.Bytes)
//	if err != nil {
//		privateKey, err = x509.ParsePKCS1PrivateKey(keyDERBlock.Bytes)
//		if err != nil {
//			return nil, nil, err
//		}
//	} else {
//		if v, ok := key.(*rsa.PrivateKey); ok {
//			privateKey = v
//		} else {
//			return nil, nil, errors.New("unsupported private key type")
//		}
//	}
//
//	x509Cert, err := x509.ParseCertificate(certDERBlock.Bytes)
//	if err != nil {
//		return nil, nil, err
//	}
//
//	// Load or create DH params
//	dhFile := p.dhFile()
//	if _, err := os.Stat(dhFile); os.IsNotExist(err) {
//		if err := os.WriteFile(dhFile, DefaultDHParams, 0644); err != nil {
//			return nil, nil, err
//		}
//	}
//
//	return privateKey, x509Cert, nil
//}
//
//func (p *PathLoader) Create() error {
//	key, cert, err := CreateCA("miniOrange", "miniOrange CA", 2048)
//	if err != nil {
//		return err
//	}
//
//	file, err := os.Create(p.caFile())
//	if err != nil {
//		return err
//	}
//	defer file.Close()
//
//	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
//	if err != nil {
//		return err
//	}
//
//	if err := pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}); err != nil {
//		return err
//	}
//
//	if err := pem.Encode(file, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
//		return err
//	}
//
//	dhFile := p.dhFile()
//	return os.WriteFile(dhFile, DefaultDHParams, 0644)
//}
//
//func TLSCertFromCert(cert *Cert, privKey crypto.PrivateKey) (tls.Certificate, error) {
//	var certBytes bytes.Buffer
//	pem.Encode(&certBytes, &pem.Block{
//		Type:  "CERTIFICATE",
//		Bytes: cert.Raw,
//	})
//
//	var keyBytes bytes.Buffer
//	switch k := privKey.(type) {
//	case *rsa.PrivateKey:
//		pem.Encode(&keyBytes, &pem.Block{
//			Type:  "RSA PRIVATE KEY",
//			Bytes: x509.MarshalPKCS1PrivateKey(k),
//		})
//	case *ecdsa.PrivateKey:
//		b, _ := x509.MarshalECPrivateKey(k)
//		pem.Encode(&keyBytes, &pem.Block{
//			Type:  "EC PRIVATE KEY",
//			Bytes: b,
//		})
//	default:
//		return tls.Certificate{}, errors.New("unsupported private key type")
//	}
//
//	return tls.X509KeyPair(certBytes.Bytes(), keyBytes.Bytes())
//}
//
//func AsteriskForms(domain string) []string {
//	parts := strings.Split(domain, ".")
//	forms := []string{domain}
//	for i := 1; i < len(parts); i++ {
//		wildcard := "*." + strings.Join(parts[i:], ".")
//		forms = append(forms, wildcard)
//	}
//	return forms
//}
