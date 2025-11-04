package cert

//
//import (
//	"bytes"
//	"crypto"
//	//nolint:staticcheck // support legacy systems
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
//	certs             map[string]*Cert
//	expireQueue       []*Cert
//	storeCap          int
//}
//
//func NewCertStore(caPath, keyPath, dhParamsPath string) (*CertStore, error) {
//	caCert, err := LoadCert(caPath)
//	if err != nil {
//		return nil, err
//	}
//
//	privateKey, err := LoadPrivateKey(keyPath)
//	if err != nil {
//		return nil, err
//	}
//
//	dhParams, err := os.ReadFile(dhParamsPath)
//	if err != nil {
//		dhParams = DefaultDHParams
//	}
//
//	return &CertStore{
//		defaultPrivateKey: privateKey,
//		defaultCA:         caCert,
//		dhParams:          dhParams,
//		certs:             make(map[string]*Cert),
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
//func (cs *CertStore) GetCert(commonName string, sans []string) (*Cert, error) {
//	cs.mu.Lock()
//	defer cs.mu.Unlock()
//
//	key := certKey(commonName, sans)
//	if cert, exists := cs.certs[key]; exists && !cert.HasExpired() {
//		return cert, nil
//	}
//
//	cert, err := cs.generateCert(commonName, sans)
//	if err != nil {
//		return nil, err
//	}
//
//	cs.certs[key] = cert
//	cs.expireQueue = append(cs.expireQueue, cert)
//
//	if len(cs.expireQueue) > cs.storeCap {
//		oldest := cs.expireQueue[0]
//		delete(cs.certs, certKey(oldest.Subject.CommonName, []string{}))
//		cs.expireQueue = cs.expireQueue[1:]
//	}
//
//	return cert, nil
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
//func LoadCert(path string) (*Cert, error) {
//	data, err := os.ReadFile(path)
//	if err != nil {
//		return nil, err
//	}
//
//	block, _ := pem.Decode(data)
//	if block == nil {
//		return nil, errors.New("failed to parse PEM block")
//	}
//
//	cert, err := x509.ParseCertificate(block.Bytes)
//	if err != nil {
//		return nil, err
//	}
//
//	return &Cert{cert, cert.PublicKey}, nil
//}
//
//func LoadPrivateKey(path string) (*rsa.PrivateKey, error) {
//	data, err := os.ReadFile(path)
//	if err != nil {
//		return nil, err
//	}
//
//	block, _ := pem.Decode(data)
//	if block == nil {
//		return nil, errors.New("failed to parse PEM block")
//	}
//
//	switch block.Type {
//	case "RSA PRIVATE KEY":
//		return x509.ParsePKCS1PrivateKey(block.Bytes)
//	case "PRIVATE KEY":
//		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
//		if err != nil {
//			return nil, err
//		}
//		switch k := key.(type) {
//		case *rsa.PrivateKey:
//			return k, nil
//		default:
//			return nil, errors.New("unsupported private key type")
//		}
//	default:
//		return nil, fmt.Errorf("unsupported key type: %s", block.Type)
//	}
//}
//
//func SaveCertAndKey(cert *Cert, privKey *rsa.PrivateKey, path string) error {
//	certOut := &bytes.Buffer{}
//	pem.Encode(certOut, &pem.Block{
//		Type:  "CERTIFICATE",
//		Bytes: cert.Raw,
//	})
//
//	keyOut := &bytes.Buffer{}
//	pem.Encode(keyOut, &pem.Block{
//		Type:  "RSA PRIVATE KEY",
//		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
//	})
//
//	if err := os.WriteFile(path+".pem", append(certOut.Bytes(), keyOut.Bytes()...), 0600); err != nil {
//		return err
//	}
//
//	return nil
//}
//
//func WriteDHParams(path string) error {
//	if _, err := os.Stat(path); os.IsNotExist(err) {
//		return os.WriteFile(path, DefaultDHParams, 0644)
//	}
//	return nil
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
//func SetupCAFiles(basePath, org string, keySize int) error {
//	if err := os.MkdirAll(basePath, 0755); err != nil {
//		return err
//	}
//
//	privKey, cert, err := CreateCA(org, org+" CA", keySize)
//	if err != nil {
//		return err
//	}
//
//	certPath := filepath.Join(basePath, "ca.pem")
//	keyPath := filepath.Join(basePath, "ca.key")
//	fmt.Println(keyPath)
//	if err := SaveCertAndKey(cert, privKey, certPath); err != nil {
//		return err
//	}
//
//	dhPath := filepath.Join(basePath, "dhparam.pem")
//	return WriteDHParams(dhPath)
//}
