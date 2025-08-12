package jwtOperations

import (
	"fmt"
	"github.com/go-jose/go-jose/v3/jwt"
	"time"
)

// ParseJWTToken parses a JWT token string and returns the claims.
func ParseJWTToken(tokenString string) (*ProxyToken, error) {
	fmt.Println("T: ", tokenString)
	fmt.Println("AccessKeyJWT: ", AccessKeyJWT)
	if tokenString == "" {
		return nil, fmt.Errorf("invalid token")
	}

	token, err := jwt.ParseSigned(tokenString)
	if err != nil {
		return nil, err
	}

	parsedToken := &ProxyToken{}

	err = token.Claims([]byte(AccessKeyJWT), parsedToken)
	if err != nil {
		return nil, err
	}

	// Check token expiration
	if parsedToken.Expiry != 0 && time.Unix(parsedToken.Expiry, 0).Before(time.Now()) {
		return nil, fmt.Errorf("expired token")
	}

	return parsedToken, nil
}

// ParseGroupJWTToken parses a JWT token string and returns the claims.
func ParseGroupJWTToken(tokenString string) (*ProxyGroupToken, error) {
	if tokenString == "" {
		return nil, fmt.Errorf("invalid token")
	}

	token, err := jwt.ParseSigned(tokenString)
	if err != nil {
		return nil, err
	}

	parsedGroupToken := &ProxyGroupToken{}

	err = token.Claims([]byte(AccessKeyJWT), parsedGroupToken)
	if err != nil {
		return nil, err
	}

	return parsedGroupToken, nil
}
