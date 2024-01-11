package ipRestriction

import (
	"strings"
)

func IpRestrictionHandler(ipList []string, restrictIP bool, ip string) bool {
	remoteAddr := strings.Split(ip, ":")[0]

	if restrictIP == true {
		for _, str := range ipList {
			if str == remoteAddr {
				return true
			}
		}
		return false
	} else {
		for _, str := range ipList {
			if str == remoteAddr {
				return false
			}
		}
		return true
	}
}
