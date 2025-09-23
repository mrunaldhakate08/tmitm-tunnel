package deviceBasedRestriction

import (
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"agent-mitmproxy-go/storage/localStorage"
)

func DeviceVerificationHandler(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken) (bool, *restrictionStructures.RestrictionTemplate) {
	deviceRestrictionData := parsedJwtToken.DeviceRestrictionData
	macAddressEncrypted := flow.Request.Header.Get("Macaddress")
	restrictionContext := map[string]string{
		"{h1}": "Device Approval Denied",
		"{p1}": "Unfortunately, your device approval request has been denied.",
		"{p2}": "Please contact your system administrator for further assistance regarding this issue.",
	}

	if deviceRestrictionData.NetworkWhitelisting && outOfNetworkMacValidation(deviceRestrictionData, localStorage.DeviceIp()) {
		return true, nil
	}

	macAddress, err := cipher_suite.DecryptXOR(macAddressEncrypted, envConfig.RetrieveAuthConfig().DeviceRestrictionEncryptionKey)
	if err != nil {
		return false, &restrictionStructures.RestrictionTemplate{
			RestrictionContext: restrictionContext,
			BodyInjection:      nil,
			IsBodyInjection:    false,
		}
	}
	if !(deviceRestrictionData.PoolWhitelisting && pooledMacValidation(deviceRestrictionData, macAddress)) {
		switch deviceRestrictionData.MacAddress[macAddress] {
		case "approved":
			{
				if !enforcedMacValidation(deviceRestrictionData, macAddress) {
					return false, &restrictionStructures.RestrictionTemplate{
						RestrictionContext: restrictionContext,
						BodyInjection:      nil,
						IsBodyInjection:    false,
					}
				}
				return true, nil
			}
		case "pending":
			{
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionContext: restrictionContext,
					BodyInjection:      nil,
					IsBodyInjection:    false,
				}
			}
		case "denied":
			{
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionContext: restrictionContext,
					BodyInjection:      nil,
					IsBodyInjection:    false,
				}
			}
		case "unverified-device":
			{
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionContext: restrictionContext,
					BodyInjection:      nil,
					IsBodyInjection:    false,
				}
			}
		default:
			{
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionContext: restrictionContext,
					BodyInjection:      nil,
					IsBodyInjection:    false,
				}
			}
		}
	}
	return true, nil
}
