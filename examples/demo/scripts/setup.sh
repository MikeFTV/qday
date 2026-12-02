#!/bin/sh
ssh-keygen -t rsa -b 2048 -f deploy_key -N ""
openssl genrsa -out legacy.key 2048
sha256sum release.tar.gz > release.sha256
