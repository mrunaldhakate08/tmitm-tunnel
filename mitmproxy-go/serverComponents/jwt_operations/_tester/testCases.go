package _tester

import (
	"time"

	"mitmproxy-go/envConfig"
	jwt_operations "mitmproxy-go/serverComponents/jwt_operations"

	"github.com/go-jose/go-jose/v3"
	"github.com/go-jose/go-jose/v3/jwt"
)

var AccessKeyJWT = envConfig.RetrieveAuthConfig().JwtSigningKey // Example key

func createTestToken(claims *jwt_operations.ProxyToken, expiry time.Duration) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.HS256, // Use jose.HS256 instead of jwt.HS256
		Key:       []byte(AccessKeyJWT),
	}, nil)
	if err != nil {
		return "", err
	}

	claims.Expiry = time.Now().Add(expiry).Unix() // Set expiry time
	token, err := jwt.Signed(signer).Claims(claims).CompactSerialize()
	if err != nil {
		return "", err
	}

	return token, nil
}

var ParseJWTTokenTestCases = []struct {
	name           string
	token          string
	expectErr      string
	expectedOutput *jwt_operations.ProxyToken
}{
	{
		name: "Valid Token",
		token: func() string {
			claims := &jwt_operations.ProxyToken{
				Organization: "Org1",
				Email:        "user@example.com",
			}
			token, _ := createTestToken(claims, 1*time.Hour)
			return token
		}(),
		expectErr: "",
		expectedOutput: &jwt_operations.ProxyToken{
			Organization: "Org1",
			Email:        "user@example.com",
			Expiry:       time.Now().Add(1 * time.Hour).Unix(), // Dynamically set expiry
		},
	},
	{
		name:           "Invalid Token",
		token:          "invalid.token.string",
		expectErr:      "illegal base64 data at input byte 4",
		expectedOutput: nil,
	},
	{
		name: "Expired Token",
		token: func() string {
			claims := &jwt_operations.ProxyToken{
				Organization: "Org1",
				Email:        "user@example.com",
			}
			token, _ := createTestToken(claims, -1*time.Hour) // Expired
			return token
		}(),
		expectErr:      "expired token",
		expectedOutput: nil,
	},
	{
		name:           "Empty Token",
		token:          "",
		expectErr:      "invalid token",
		expectedOutput: nil,
	},
}
