
FROM scratch

ADD src/saml-idp /
ADD resources/docker-config.json /
ADD resources/cert.pem /
ADD resources/key.pem /

CMD ["/saml-idp", "/docker-config.json"]

