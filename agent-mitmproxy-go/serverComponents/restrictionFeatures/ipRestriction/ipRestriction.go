package ipRestriction

func IpRestrictionHandler(ipList []string, restrictIP bool, ip string, uuid string, rcuid string) bool {
	if restrictIP == true {
		for _, str := range ipList {
			if str == ip {
				return true
			}
		}
		return false
	} else {
		for _, str := range ipList {
			if str == ip {
				return false
			}
		}
		return true
	}
}
