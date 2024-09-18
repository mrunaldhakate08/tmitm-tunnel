package slack

import (
	"strings"
)

type ApplicationSelector interface {
	SelectApplication(host string) string
}

type SlackApplicationSelector struct{}

func (g SlackApplicationSelector) SelectApplication(host string) string {
	if strings.Contains(host, "slack.com") {
		return "slack"
	}
	return "public"
}
