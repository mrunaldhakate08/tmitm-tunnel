FROM golang:1.21.1-alpine

WORKDIR /mitmproxy-go

COPY mitmproxy-go /mitmproxy-go

RUN apk update

RUN apk add build-base 

RUN apk add brotli

RUN apk add brotli-dev  

RUN go mod tidy

RUN go build -o mitmproxy-go main.go

EXPOSE 443

CMD ["/bin/sh"]

