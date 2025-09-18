package main

import (
	"crypto/tls"
	"fmt"
	"log"
)

// GetCertificateDetails fetches and prints the certificate details of a given domain.
func GetCertificateDetails(domain string) (*tls.Certificate, error) {
	dialer := &tls.Dialer{
		Config: &tls.Config{
			InsecureSkipVerify: true, // Skip verification, only to fetch details
		},
	}

	conn, err := dialer.Dial("tcp", domain+":443")
	if err != nil {
		return nil, fmt.Errorf("failed to connect to domain: %v", err)
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("failed to assert TLS connection")
	}
	err = tlsConn.Handshake()
	if err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %v", err)
	}
	// connCtx.ServerConn.TLSState().PeerCertificates[0].DNSNames
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found")
	}

	cert := certs[0] // Fetch the first certificate (leaf certificate)

	fmt.Println("Certificate Details:")
	fmt.Println("Subject:", cert.Subject)
	fmt.Println("Issuer:", cert.Issuer)
	fmt.Println("Valid From:", cert.NotBefore)
	fmt.Println("Valid Until:", cert.NotAfter)
	fmt.Println("DNS Names:", cert.DNSNames)
	fmt.Println("Serial Number:", cert.SerialNumber)

	return &tls.Certificate{}, nil
}

func main() {
	domain := "ind01.safelinks.protection.outlook.com" // Change this to the required domain
	_, err := GetCertificateDetails(domain)
	if err != nil {
		log.Fatalf("Error: %v", err)
	}
}
