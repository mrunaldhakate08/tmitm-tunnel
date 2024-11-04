FROM golang:1.19-alpine

WORKDIR /mitmproxy-go

COPY mitmproxy-go /mitmproxy-go

RUN apk update

RUN apk add build-base 

RUN apk add brotli

RUN apk add brotli-dev  

RUN go mod tidy

RUN go build -o mitmproxy-go main.go

EXPOSE 443

RUN apk --no-cache add dpkg

RUN wget https://amazoncloudwatch-agent-ap-south-1.s3.ap-south-1.amazonaws.com/debian/arm64/latest/amazon-cloudwatch-agent.deb

RUN dpkg-deb -x amazon-cloudwatch-agent.deb cloudwatch-agent

RUN rm -f amazon-cloudwatch-agent.deb

RUN cp -r cloudwatch-agent/opt/* /opt/ 

RUN rm -rf cloudwatch-agent

RUN chmod +x /opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent

RUN mv /mitmproxy-go/cloudwatch-config.json /opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json

CMD ["/bin/sh"]

