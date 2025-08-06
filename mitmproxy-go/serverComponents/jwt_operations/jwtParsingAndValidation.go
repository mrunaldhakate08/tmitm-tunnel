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
	logger.Debug("JWT parsing details - TokenLength: %d, Token: %s", len(tokenString), tokenString)

	if tokenString == "" {
		logger.ErrorWithErr(fmt.Errorf("invalid token"), "Empty token string provided for parsing")
		logger.Debug("JWT parsing failed - EmptyToken: true")
		return nil, fmt.Errorf("invalid token")
	}

	logger.Debug("Parsing signed JWT token")
	token, err := jwt.ParseSigned(tokenString)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to parse signed JWT token")
		logger.Debug("JWT token parsing failed - Token: %s, Error: %v", tokenString, err)
		return nil, err
	}
	logger.Debug("JWT token parsed successfully - ParsedToken: %+v", token)

	logger.Debug("Creating ProxyToken structure for claims extraction")
	parsedToken := &ProxyToken{}

	logger.Debug("Extracting JWT claims using access key")
	logger.Debug("Claims extraction details - AccessKey: %s, ParsedToken: %+v", AccessKeyJWT, parsedToken)
	err = token.Claims([]byte(AccessKeyJWT), parsedToken)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to extract JWT claims")
		logger.Debug("JWT claims extraction failed - Token: %s, AccessKey: %s, Error: %v",
			tokenString, AccessKeyJWT, err)
		return nil, err
	}
	logger.Debug("JWT claims extracted successfully - ParsedToken: %+v", parsedToken)

	// Check token expiration
	if parsedToken.Expiry != 0 && time.Unix(parsedToken.Expiry, 0).Before(time.Now()) {
		logger.ErrorWithErr(fmt.Errorf("expired token"), "Expired token")
		logger.Debug("JWT token expired - Token: %s, Expiry: %d", tokenString, parsedToken.Expiry)
		return nil, fmt.Errorf("expired token")
	}

	logger.Info("JWT token parsing and validation completed successfully")
	logger.Debug("JWT parsing completed - ParsedToken: %+v", parsedToken)
	return parsedToken, nil
}

// ParseGroupJWTToken parses a JWT token string and returns the claims.
func ParseGroupJWTToken(tokenString string) (*ProxyGroupToken, error) {
	logger.Info("Starting group JWT token parsing and validation")
	logger.Debug("Group JWT parsing details - TokenLength: %d, Token: %s", len(tokenString), tokenString)

	if tokenString == "" {
		logger.ErrorWithErr(fmt.Errorf("invalid token"), "Empty token string provided for group JWT parsing")
		logger.Debug("Group JWT parsing failed - EmptyToken: true")
		return nil, fmt.Errorf("invalid token")
	}

	logger.Debug("Parsing signed group JWT token")
	token, err := jwt.ParseSigned(tokenString)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to parse signed group JWT token")
		logger.Debug("Group JWT token parsing failed - TokenString: %s, Error: %v", tokenString, err)
		return nil, err
	}
	logger.Debug("Group JWT token parsed successfully - ParsedToken: %+v", token)

	logger.Debug("Creating ProxyGroupToken structure for claims extraction")
	parsedGroupToken := &ProxyGroupToken{}

	logger.Debug("Extracting group JWT claims using access key")
	logger.Debug("Group claims extraction details - AccessKeyJWT: %s, ParsedGroupToken: %+v", AccessKeyJWT, parsedGroupToken)
	err = token.Claims([]byte(AccessKeyJWT), parsedGroupToken)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to extract group JWT claims")
		logger.Debug("Group JWT claims extraction failed - TokenString: %s, AccessKeyJWT: %s, Error: %v",
			tokenString, AccessKeyJWT, err)
		return nil, err
	}
	logger.Debug("Group JWT claims extracted successfully - ParsedGroupToken: %+v", parsedGroupToken)
	logger.Info("Group JWT token parsing and validation completed successfully")

	return parsedGroupToken, nil
}
