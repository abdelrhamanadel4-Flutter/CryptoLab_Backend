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
