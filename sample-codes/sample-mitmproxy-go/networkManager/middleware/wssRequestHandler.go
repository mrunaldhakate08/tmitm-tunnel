package middleware

import (
	"net/http"
)

func WebSocketRequestMiddlewareHandler(req *http.Request) bool {
	return true

}
