from pydantic import BaseModel, Field


class HashRequest(BaseModel):
    algorithm: str = "md5"
    message: str = Field(..., min_length=0)


class HashResponse(BaseModel):
    algorithm: str
    input: str
    hash: str
    hash_length: int


class EncryptRequest(BaseModel):
    algorithm: str
    message: str
    key: str = ""
    p: int | None = None
    q: int | None = None
    e: int | None = None


class DecryptRequest(BaseModel):
    algorithm: str
    message: str
    key: str = ""
    p: int | None = None
    q: int | None = None
    e: int | None = None


class CryptoResponse(BaseModel):
    algorithm: str
    result: str
    public_key: dict | None = None
    private_key: dict | None = None


class DHRequest(BaseModel):
    prime: int = Field(default=23, gt=2)
    base: int = Field(default=5, gt=1)
    private_a: int = Field(default=6, gt=0)
    private_b: int = Field(default=15, gt=0)


class DHResponse(BaseModel):
    public_a: int
    public_b: int
    shared_key_a: int
    shared_key_b: int
    keys_match: bool


class EncryptTextRequest(BaseModel):
    message: str
    key: str = Field(..., min_length=10, max_length=10, pattern="^[01]+$")


class EncryptTextResponse(BaseModel):
    algorithm: str
    result: str
    block_count: int


class DecryptTextRequest(BaseModel):
    message: str
    key: str = Field(..., min_length=10, max_length=10, pattern="^[01]+$")


class DecryptTextResponse(BaseModel):
    algorithm: str
    result: str
    block_count: int


class KeygenRequest(BaseModel):
    p: int | None = None
    q: int | None = None
    e: int | None = None


class KeygenResponse(BaseModel):
    algorithm: str
    public_key: dict
    private_key: dict
    parameters: dict


# -------------------- Diffie-Hellman --------------------
class DHParamsRequest(BaseModel):
    prime: int | None = Field(default=None, gt=2)
    base: int | None = Field(default=None, gt=1)


class DHParamsResponse(BaseModel):
    prime: int
    base: int
    note: str = "Small demonstration parameters are for education only and are not secure for production."


class DHKeyPairRequest(BaseModel):
    prime: int = Field(..., gt=2)
    base: int = Field(..., gt=1)
    private_key: int | None = Field(default=None, gt=0)


class DHKeyPairResponse(BaseModel):
    prime: int
    base: int
    private_key: int
    public_key: int
    note: str = "Private key is generated randomly when not provided. Educational use only."


class DHSharedSecretRequest(BaseModel):
    prime: int = Field(..., gt=2)
    other_public: int = Field(..., gt=1)
    private_key: int = Field(..., gt=0)


class DHSharedSecretResponse(BaseModel):
    prime: int
    shared_secret: int


class DHExchangeRequest(BaseModel):
    prime: int | None = Field(default=None, gt=2)
    base: int | None = Field(default=None, gt=1)


class DHExchangeResponse(BaseModel):
    prime: int
    base: int
    private_a: int
    private_b: int
    public_a: int
    public_b: int
    shared_key_a: int
    shared_key_b: int
    keys_match: bool
    note: str