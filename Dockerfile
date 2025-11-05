
FROM scratch

ADD src/saml-idp /
ADD resources/docker-config.json /resources/config.json
ADD resources/cert.pem /resources/cert.pem
ADD resources/key.pem /resources/key.pem

CMD ["/saml-idp", "/resources/config.json"]

