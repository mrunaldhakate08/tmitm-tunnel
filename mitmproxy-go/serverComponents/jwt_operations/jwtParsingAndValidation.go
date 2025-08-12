package jwtOperations

import (
	"fmt"
	"mitmproxy-go/loggerComponents/logger"
	"time"

	"github.com/go-jose/go-jose/v3/jwt"
)

// ParseJWTToken parses a JWT token string and returns the claims.
func ParseJWTToken(tokenString string) (*ProxyToken, error) {
	logger.Info("Starting JWT token parsing and validation")
	logger.Debug("JWT parsing details - Token: %s", tokenString)

	if tokenString == "" {
		logger.Error("Empty token string provided for parsing")
		return nil, fmt.Errorf("invalid token")
	}

	logger.Debug("Parsing signed JWT token")
	token, err := jwt.ParseSigned(tokenString)
	if err != nil {
		logger.Error("Failed to parse signed JWT token, Token: %s, Error: %v", tokenString, err)
		return nil, err
	}
	logger.Debug("JWT token parsed successfully - ParsedToken Contains: %t", token != nil)

	logger.Debug("Creating ProxyToken structure for claims extraction")
	parsedToken := &ProxyToken{}

	logger.Debug("Extracting JWT claims using access key")
	logger.Debug("Claims extraction details - AccessKey Contains: %v, ParsedToken Contains: %t", AccessKeyJWT != "", parsedToken != nil)
	err = token.Claims([]byte(AccessKeyJWT), parsedToken)
	if err != nil {
		logger.Error("Failed to extract JWT claims, Token: %s, AccessKey Contains: %v, Error: %v",
			tokenString, AccessKeyJWT != "", err)
		return nil, err
	}
	logger.Debug("JWT claims extracted successfully - ParsedToken Contains: %t", parsedToken != nil)

	// Check token expiration
	if parsedToken.Expiry != 0 && time.Unix(parsedToken.Expiry, 0).Before(time.Now()) {
		logger.Error("Expired token, Token: %s, Expiry: %d", tokenString, parsedToken.Expiry)
		return nil, fmt.Errorf("expired token")
	}

	logger.Info("JWT token parsing and validation completed successfully")
	logger.Debug("JWT parsing completed - ParsedToken Contains: %t", parsedToken != nil)
	return parsedToken, nil
}

// ParseGroupJWTToken parses a JWT token string and returns the claims.
func ParseGroupJWTToken(tokenString string) (*ProxyGroupToken, error) {
	logger.Info("Starting group JWT token parsing and validation")
	logger.Debug("Group JWT parsing details - Token: %s", tokenString)

	if tokenString == "" {
		logger.Error("Empty token string provided for group JWT parsing")
		return nil, fmt.Errorf("invalid token")
	}

	logger.Debug("Parsing signed group JWT token")
	token, err := jwt.ParseSigned(tokenString)
	if err != nil {
		logger.Error("Failed to parse signed group JWT token, TokenString: %s, Error: %v", tokenString, err)
		return nil, err
	}
	logger.Debug("Group JWT token parsed successfully - ParsedToken Contains: %t", token != nil)

	logger.Debug("Creating ProxyGroupToken structure for claims extraction")
	parsedGroupToken := &ProxyGroupToken{}

	logger.Debug("Extracting group JWT claims using access key")
	logger.Debug("Group claims extraction details - AccessKeyJWT Contains: %v, ParsedGroupToken Contains: %t", AccessKeyJWT != "", parsedGroupToken != nil)
	err = token.Claims([]byte(AccessKeyJWT), parsedGroupToken)
	if err != nil {
		logger.Error("Failed to extract group JWT claims, TokenString: %s, AccessKeyJWT Contains: %v, Error: %v",
			tokenString, AccessKeyJWT != "", err)
		return nil, err
	}
	logger.Debug("Group JWT claims extracted successfully - ParsedGroupToken Contains: %t", parsedGroupToken != nil)
	logger.Info("Group JWT token parsing and validation completed successfully")

	return parsedGroupToken, nil
}
