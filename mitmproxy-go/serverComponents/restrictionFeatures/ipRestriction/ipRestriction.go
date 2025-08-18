package ipRestriction

import (
	"mitmproxy-go/loggerComponents/logger"
)

func IpRestrictionHandler(ipList []string, restrictIP bool, ip string, uuid string, rcuid string) bool {
	logger.Info("Starting IP-based restriction handler")
	logger.Debug("IP restriction details - IP: %s, RestrictIP: %t, IPList: %v",
		ip, restrictIP, ipList)

	if restrictIP == true {
		logger.Debug("Whitelist mode - checking if IP is in allowed list")
		for _, str := range ipList {
			if str == ip {
				logger.Info("IP restriction passed - IP found in whitelist")
				logger.Debug("IP access granted - IP: %s, MatchedEntry: %s", ip, str)
				return true
			}
		}
		logger.Info("IP restriction failed - IP not found in whitelist")
		logger.Debug("IP access denied - IP: %s, WhitelistMode: true, IPList: %v", ip, ipList)
		return false
	} else {
		logger.Debug("Blacklist mode - checking if IP is in denied list")
		for _, str := range ipList {
			if str == ip {
				logger.Info("IP restriction failed - IP found in blacklist")
				logger.Debug("IP access denied - IP: %s, MatchedEntry: %s", ip, str)
				return false
			}
		}
		logger.Info("IP restriction passed - IP not found in blacklist")
		logger.Debug("IP access granted - IP: %s, BlacklistMode: true, IPList: %v", ip, ipList)
		return true
	}
}
