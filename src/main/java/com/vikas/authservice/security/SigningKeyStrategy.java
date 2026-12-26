package com.vikas.authservice.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.jwk.JWK;

import java.util.Set;

/**
 * Key generation, PEM loading, and JWS signer/verifier factory for a signing algorithm.
 */
public interface SigningKeyStrategy {

    Set<String> supportedAlgorithms();

    JWK generateKey(JWSAlgorithm algorithm);

    JWK loadFromPem(JWSAlgorithm algorithm, String privatePem, String publicPem, String configuredKid);

    JWSSigner createSigner(JWK privateKey) throws JOSEException;

    JWSVerifier createVerifier(JWK publicKey) throws JOSEException;
}
