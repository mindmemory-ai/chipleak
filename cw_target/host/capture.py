"""Host-side helpers for assembling SimpleSerial 1.1 command lines."""


def build_command(opcode: str, payload: bytes) -> bytes:
    """Return a SimpleSerial 1.1 command line: opcode + lowercase-hex payload + \\n.

    Args:
        opcode: A single ASCII character identifying the command.
        payload: Up to 64 bytes to encode as hex.

    Returns:
        The encoded command line as bytes.

    Raises:
        ValueError: If ``opcode`` is not exactly one ASCII character or
            ``payload`` is longer than 64 bytes.
    """
    if not isinstance(opcode, str) or len(opcode) != 1 or not opcode.isascii():
        raise ValueError("opcode must be a single ASCII character")
    if len(payload) > 64:
        raise ValueError("payload must be 64 bytes or less")
    return f"{opcode}{payload.hex()}\n".encode("ascii")


def plan_rsa_key(key: bytes) -> list[bytes]:
    """Split a 256-byte RSA key into 8 SimpleSerial frames.

    Each frame is 33 bytes: a one-byte index followed by a 32-byte chunk of
    the key.

    Args:
        key: The 256-byte RSA private key material.

    Returns:
        A list of 8 frames.

    Raises:
        ValueError: If ``key`` is not exactly 256 bytes.
    """
    if len(key) != 256:
        raise ValueError("key must be exactly 256 bytes")
    return [bytes([i]) + key[i * 32 : (i + 1) * 32] for i in range(8)]


def plan_dilithium_reads() -> list[bytes]:
    """Return the 73 single-byte read indices for a Dilithium signature.

    The device stores a 2336-byte signature internally and streams it back in
    32-byte chunks. Each read command carries the chunk index as its payload.
    """
    return [bytes([i]) for i in range(73)]
