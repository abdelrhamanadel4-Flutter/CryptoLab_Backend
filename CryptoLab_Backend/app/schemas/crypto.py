from pydantic import BaseModel, ConfigDict, Field, StrictInt, model_validator


class HashRequest(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"algorithm": "md5", "message": "abc"}
    ]})

    algorithm: str = Field(default="md5", strict=True)
    message: str = Field(..., strict=True, max_length=65536)


class HashResponse(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {
            "algorithm": "MD5",
            "input": "abc",
            "hash": "900150983cd24fb0d6963f7d28e17f72",
            "hash_length": 32,
        }
    ]})

    algorithm: str
    input: str
    hash: str
    hash_length: int


class EncryptRequest(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"algorithm": "sdes", "message": "10100010", "key": "1010000010"},
        {"algorithm": "rsa", "message": "65", "p": 53, "q": 59, "e": 3}
    ]})

    algorithm: str
    message: str
    key: str = ""
    p: int | None = None
    q: int | None = None
    e: int | None = None


class DecryptRequest(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"algorithm": "sdes", "message": "01100011", "key": "1010000010"},
        {"algorithm": "rsa", "message": "2576", "p": 53, "q": 59, "e": 3}
    ]})

    algorithm: str
    message: str
    key: str = ""
    p: int | None = None
    q: int | None = None
    e: int | None = None


class CryptoResponse(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"algorithm": "S-DES", "result": "01100011", "public_key": None, "private_key": None},
        {"algorithm": "RSA", "result": "2576", "public_key": {"e": 3, "n": 3127}, "private_key": None},
        {"algorithm": "RSA", "result": "65", "public_key": None, "private_key": {"d": 2011, "n": 3127}},
    ]})

    algorithm: str
    result: str
    public_key: dict | None = None
    private_key: dict | None = None


class SimulationRequest(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {
            "prime": 23,
            "base": 5,
            "private_a": 6,
            "private_b": 15,
        },
        {"algorithm": "md5", "message": "abc"},
        {"algorithm": "s-des", "message": "hello", "key": "1010000010"},
        {"algorithm": "rsa", "message": "65", "p": 53, "q": 59, "e": 3},
    ]})

    algorithm: str = Field(default="diffie-hellman", strict=True, min_length=1, max_length=32)
    prime: StrictInt | None = Field(default=None, gt=2, le=2_147_483_647)
    base: StrictInt | None = Field(default=None, gt=1, le=2_147_483_646)
    private_a: StrictInt | None = Field(default=None, gt=0, le=2_147_483_647)
    private_b: StrictInt | None = Field(default=None, gt=0, le=2_147_483_647)
    message: str | None = Field(default=None, strict=True, max_length=65536)
    key: str | None = Field(default=None, strict=True, max_length=128)
    p: StrictInt | None = Field(default=None, gt=1, le=1_000_000)
    q: StrictInt | None = Field(default=None, gt=1, le=1_000_000)
    e: StrictInt | None = Field(default=None, gt=1, le=1_000_000_000_000)
    mode: str | None = Field(default=None, strict=True, max_length=16)
    iv: str | None = Field(default=None, strict=True, max_length=128)

    @model_validator(mode="after")
    def rsa_parameters_are_paired(self):
        if (self.p is None) != (self.q is None):
            raise ValueError("Provide both p and q for RSA simulation, or omit both.")
        return self


DHRequest = SimulationRequest


class SimulationStep(BaseModel):
    title: str
    explanation: str
    input: str
    output: str


class SimulationResponse(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {
            "algorithm": "diffie-hellman",
            "steps": [
                {
                    "title": "Public parameters",
                    "explanation": "Use the submitted prime modulus and base.",
                    "input": "prime=23, base=5",
                    "output": "prime=23, base=5",
                },
                {
                    "title": "Alice public value",
                    "explanation": "Calculate A = base^private_a mod prime.",
                    "input": "5^6 mod 23",
                    "output": "8",
                },
                {
                    "title": "Bob public value",
                    "explanation": "Calculate B = base^private_b mod prime.",
                    "input": "5^15 mod 23",
                    "output": "19",
                },
                {
                    "title": "Public value exchange",
                    "explanation": "Exchange A and B; private exponents are not exchanged.",
                    "input": "A=8, B=19",
                    "output": "Alice receives B=19; Bob receives A=8",
                },
                {
                    "title": "Alice shared-secret calculation",
                    "explanation": "Calculate shared_a = B^private_a mod prime.",
                    "input": "19^6 mod 23",
                    "output": "2",
                },
                {
                    "title": "Bob shared-secret calculation",
                    "explanation": "Calculate shared_b = A^private_b mod prime.",
                    "input": "8^15 mod 23",
                    "output": "2",
                },
                {
                    "title": "Shared-secret comparison",
                    "explanation": "Compare the independently calculated values.",
                    "input": "2 and 2",
                    "output": "True",
                },
            ],
            "result": "2",
            "public_a": 8,
            "public_b": 19,
            "shared_key_a": 2,
            "shared_key_b": 2,
            "keys_match": True,
        }
    ]})

    algorithm: str
    steps: list[SimulationStep]
    result: str
    public_a: int | None = None
    public_b: int | None = None
    shared_key_a: int | None = None
    shared_key_b: int | None = None
    keys_match: bool | None = None


DHResponse = SimulationResponse


class EncryptTextRequest(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"message": "text", "key": "1010000010"}
    ]})

    message: str = Field(..., strict=True, min_length=1, max_length=65536)
    key: str = Field(..., strict=True, min_length=10, max_length=10, pattern="^[01]{10}$")


class EncryptTextResponse(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"algorithm": "s-des", "result": "8ef8728e", "block_count": 4, "original_length": 4, "encoding": "utf-8"}
    ]})

    algorithm: str
    result: str
    block_count: int
    original_length: int | None = None
    encoding: str | None = None


class DecryptTextRequest(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"message": "8ef8728e", "key": "1010000010", "original_length": 4, "encoding": "utf-8"}
    ]})

    message: str = Field(..., strict=True, min_length=1, max_length=131072)
    key: str = Field(..., strict=True, min_length=10, max_length=10, pattern="^[01]{10}$")
    original_length: int | None = Field(default=None, ge=0)
    encoding: str | None = Field(default="utf-8", max_length=32)


class DecryptTextResponse(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"algorithm": "s-des", "result": "text", "block_count": 4}
    ]})

    algorithm: str
    result: str
    block_count: int


class RSAKeygenRequest(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"algorithm": "rsa", "p": 53, "q": 59, "e": 3},
        {"algorithm": "rsa"}
    ]})

    algorithm: str = "rsa"
    p: int | None = Field(default=None, gt=1)
    q: int | None = Field(default=None, gt=1)
    e: int | None = Field(default=None, gt=1)

    @model_validator(mode="after")
    def validate_params(self):
        if (self.p is None) != (self.q is None):
            raise ValueError("Provide both p and q, or omit both.")
        return self


class RSAKeygenResponse(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"algorithm": "rsa", "public_key": {"e": 3, "n": 3127}, "private_key": {"d": 2011, "n": 3127}, "parameters": {"p": 53, "q": 59, "phi": 3016}}
    ]})

    algorithm: str
    public_key: dict
    private_key: dict
    parameters: dict


# Backward-compatible aliases
KeygenRequest = RSAKeygenRequest
KeygenResponse = RSAKeygenResponse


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