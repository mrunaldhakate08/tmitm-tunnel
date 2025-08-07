package ipRestriction

import (
	"mitmproxy-go/loggerComponents/logger"
)

func IpRestrictionHandler(ipList []string, restrictIP bool, ip string, uuid string, rcuid string) bool {
	logger.SetRequestID(uuid)
	logger.Info("Starting IP-based restriction handler")
	logger.Debug("IP restriction details - IP: %s, RestrictIP: %t, IPListCount: %d, IPList: %v",
		ip, restrictIP, len(ipList), ipList)

	logger.Debug("Evaluating IP restriction logic")
	if restrictIP == true {
		logger.Debug("Whitelist mode - checking if IP is in allowed list")
		for i, str := range ipList {
			logger.Debug("Checking IP against whitelist entry %d - IP: %s, AllowedIP: %s", i, ip, str)
			if str == ip {
				logger.Info("IP restriction passed - IP found in whitelist")
				logger.Debug("IP access granted - IP: %s, MatchedEntry: %s, Position: %d", ip, str, i)
				return true
			}
		}
		logger.Info("IP restriction failed - IP not found in whitelist")
		logger.Debug("IP access denied - IP: %s, WhitelistMode: true, IPList: %v", ip, ipList)
		return false
	} else {
		logger.Debug("Blacklist mode - checking if IP is in denied list")
		for i, str := range ipList {
			logger.Debug("Checking IP against blacklist entry %d - IP: %s, DeniedIP: %s", i, ip, str)
			if str == ip {
				logger.Info("IP restriction failed - IP found in blacklist")
				logger.Debug("IP access denied - IP: %s, MatchedEntry: %s, Position: %d", ip, str, i)
				return false
			}
		}
		logger.Info("IP restriction passed - IP not found in blacklist")
		logger.Debug("IP access granted - IP: %s, BlacklistMode: true, IPList: %v", ip, ipList)
		return true
	}
}
