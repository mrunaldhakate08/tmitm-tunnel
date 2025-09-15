package notifications

import (
	"github.com/go-toast/toast"
)


func ShowNotification(title, message string) {
	n := toast.Notification{
		AppID:   "miniOrange Watchdog",
		Title:   title,
		Message: message,
	}
	n.Push()
}
