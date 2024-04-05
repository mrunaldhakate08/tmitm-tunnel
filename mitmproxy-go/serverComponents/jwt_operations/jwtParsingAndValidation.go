package jwtOperations

import (
	"fmt"
	"github.com/go-jose/go-jose/v3/jwt"
)

// ParseJWTToken parses a JWT token string and returns the claims.
func ParseJWTToken(tokenString string) (*ProxyToken, error) {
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
	//fmt.Println("Returning Parsed Token : ", parsedToken)
	return parsedToken, nil

}
