import base64
import hashlib
import hmac
import json
import time

import pytest

from nexbackend.security.authentication import ApiKeyAuthenticator, AuthError, Authenticator, JwtAuthenticator

SECRET = "unit-test-secret"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(claims, secret=SECRET, alg="HS256", header_alg=None):
    header = b64(json.dumps({"alg": header_alg or alg, "typ": "JWT"}).encode())
    payload = b64(json.dumps(claims).encode())
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    sig = b64(hmac.new(secret.encode(), f"{header}.{payload}".encode(), digest).digest())
    return f"{header}.{payload}.{sig}"


def test_api_key_accepts_valid_and_rejects_others():
    auth = ApiKeyAuthenticator("X-API-Key", ["key-one", "key-two"])
    assert auth.authenticate({"x-api-key": "key-two"}).method == "api_key"
    for headers in ({}, {"x-api-key": ""}, {"x-api-key": "nope"}):
        with pytest.raises(AuthError):
            auth.authenticate(headers)


def test_api_key_requires_at_least_one_key():
    with pytest.raises(ValueError):
        ApiKeyAuthenticator("X-API-Key", [])


def test_jwt_valid_token():
    jwt = JwtAuthenticator(SECRET)
    result = jwt.authenticate({"authorization": "Bearer " + make_jwt({"sub": "alice", "exp": time.time() + 60})})
    assert result.subject == "alice"


@pytest.mark.parametrize("alg", ["HS384", "HS512"])
def test_jwt_other_hmac_algorithms(alg):
    jwt = JwtAuthenticator(SECRET, alg)
    assert jwt.verify(make_jwt({"sub": "x"}, alg=alg))["sub"] == "x"


def test_jwt_rejects_bad_signature_and_wrong_secret():
    jwt = JwtAuthenticator(SECRET)
    with pytest.raises(AuthError):
        jwt.verify(make_jwt({"sub": "a"}, secret="other"))
    token = make_jwt({"sub": "a"})
    with pytest.raises(AuthError):
        jwt.verify(token[:-3] + "AAA")


def test_jwt_rejects_alg_none_and_alg_confusion():
    jwt = JwtAuthenticator(SECRET)
    none_token = f"{b64(json.dumps({'alg': 'none'}).encode())}.{b64(json.dumps({'sub': 'a'}).encode())}."
    with pytest.raises(AuthError):
        jwt.verify(none_token)
    with pytest.raises(AuthError):
        jwt.verify(make_jwt({"sub": "a"}, alg="HS512"))  # configured for HS256


def test_jwt_time_claims_with_leeway():
    now = 1_000_000.0
    jwt = JwtAuthenticator(SECRET, leeway=10, clock=lambda: now)
    assert jwt.verify(make_jwt({"exp": now - 5}))  # inside leeway
    with pytest.raises(AuthError):
        jwt.verify(make_jwt({"exp": now - 60}))
    with pytest.raises(AuthError):
        jwt.verify(make_jwt({"nbf": now + 60}))


def test_jwt_issuer_and_audience():
    jwt = JwtAuthenticator(SECRET, issuer="https://auth.example.com", audience="my-api")
    assert jwt.verify(make_jwt({"iss": "https://auth.example.com", "aud": ["x", "my-api"]}))
    with pytest.raises(AuthError):
        jwt.verify(make_jwt({"iss": "https://evil.example", "aud": "my-api"}))
    with pytest.raises(AuthError):
        jwt.verify(make_jwt({"iss": "https://auth.example.com", "aud": "other"}))


@pytest.mark.parametrize("token", ["", "abc", "a.b", "a.b.c", "!!!.???.***"])
def test_jwt_malformed(token):
    with pytest.raises(AuthError):
        JwtAuthenticator(SECRET).verify(token)


def test_jwt_requires_bearer_scheme():
    with pytest.raises(AuthError):
        JwtAuthenticator(SECRET).authenticate({"authorization": "Basic abc"})


def test_authenticator_accepts_either_method_and_strips_gateway_key():
    chain = Authenticator(ApiKeyAuthenticator("X-API-Key", ["k"]), JwtAuthenticator(SECRET))
    assert chain.authenticate({"x-api-key": "k"}).method == "api_key"
    assert chain.authenticate({"authorization": "Bearer " + make_jwt({"sub": "a"})}).method == "jwt"
    with pytest.raises(AuthError):
        chain.authenticate({})
    assert chain.stripped_headers == {"x-api-key"}
