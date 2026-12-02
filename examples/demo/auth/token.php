<?php
// Issue an access token signed with the private key
$header = ['typ' => 'JWT', 'alg' => 'RS256'];
$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
openssl_sign($payload, $signature, $key, OPENSSL_ALGO_SHA256);
