from qdrant_client.crypto import (
    CkksEncryptedQueryConfig,
    CkksPublicMaterial,
    OpenFheCkksQueryEncryptor,
    b64url_nopad_decode,
    build_ckks_encrypted_query_vector,
    ckks_client_query_signature_message,
    ckks_context_digest,
    sha256_b64url_nopad,
)


class FakeEncryptor:
    ciphertext = b"ciphertext payload bytes"

    def __init__(self):
        self.values = None
        self.slots = None

    def encrypt(self, values, slots):
        self.values = values
        self.slots = slots
        return self.ciphertext


class FakeSigner:
    signature = b"\x07" * 64

    def __init__(self):
        self.message = None

    def sign(self, message):
        self.message = message
        return self.signature


def test_ckks_context_digest_matches_qdrant_sec_public_material_contract():
    assert (
        ckks_context_digest(
            crypto_context=b"openfhe context",
            public_key=b"openfhe public key",
        )
        == "xLRqjIr_QNRwTXfHZnMY285NOezTbGGARvFNwr32vv0"
    )
    assert (
        CkksPublicMaterial(
            crypto_context=b"openfhe context",
            public_key=b"openfhe public key",
        ).context_digest_b64url
        == "xLRqjIr_QNRwTXfHZnMY285NOezTbGGARvFNwr32vv0"
    )


def test_build_ckks_encrypted_query_vector_signs_server_message():
    encryptor = FakeEncryptor()
    signer = FakeSigner()
    config = CkksEncryptedQueryConfig(
        collection_id="collection-uuid",
        vector_name="embedding",
        key_id="tenant-a:vector",
        rk_id="tenant-a/vector-v1",
        rk_epoch=3,
        context_digest=b"\x01" * 32,
        slots=8,
        signature_key_id="tenant-a/query-signing-v1",
    )

    query = build_ckks_encrypted_query_vector(
        [1.0, 2.0],
        config=config,
        encryptor=encryptor,
        signer=signer,
        query_nonce=b"\x02" * 12,
    )

    envelope = query.envelope
    assert encryptor.values == [1.0, 2.0]
    assert encryptor.slots == 8
    assert envelope.scheme == "openfhe-ckks"
    assert envelope.security_profile == "ckks-128-n16384-d4-scale50"
    assert envelope.query_nonce == "AgICAgICAgICAgIC"
    assert b64url_nopad_decode(envelope.ciphertext) == FakeEncryptor.ciphertext
    assert envelope.ciphertext_sha256 == sha256_b64url_nopad(FakeEncryptor.ciphertext)
    assert b64url_nopad_decode(envelope.signature.sig) == FakeSigner.signature
    assert signer.message == ckks_client_query_signature_message(
        collection_id="collection-uuid",
        vector_name="embedding",
        key_id="tenant-a:vector",
        rk_id="tenant-a/vector-v1",
        rk_epoch=3,
        query_nonce="AgICAgICAgICAgIC",
        context_digest=envelope.context_digest,
        slots=8,
        encrypted_query=FakeEncryptor.ciphertext,
        signature_alg="ed25519",
        signature_key_id="tenant-a/query-signing-v1",
    )


class FakeCiphertext:
    def __init__(self, payload):
        self.payload = payload


class FakeOpenFheContext:
    def __init__(self):
        self.plaintext_args = None
        self.encrypt_args = None

    def MakeCKKSPackedPlaintext(self, *args, **kwargs):
        self.plaintext_args = (args, kwargs)
        return ("plaintext", args, kwargs)

    def Encrypt(self, public_key, plaintext):
        self.encrypt_args = (public_key, plaintext)
        return FakeCiphertext(b"serialized-openfhe-ciphertext")


def test_openfhe_encryptor_uses_context_public_key_and_serializer():
    context = FakeOpenFheContext()
    encryptor = OpenFheCkksQueryEncryptor(
        crypto_context=context,
        public_key="public-key",
        serializer=lambda ciphertext: ciphertext.payload,
    )

    encrypted = encryptor.encrypt([1.0, 2.0], slots=4)

    assert encrypted == b"serialized-openfhe-ciphertext"
    assert context.plaintext_args == (([1.0, 2.0],), {"slots": 4})
    assert context.encrypt_args[0] == "public-key"
    assert context.encrypt_args[1][0] == "plaintext"
