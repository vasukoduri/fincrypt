class FincryptError(Exception):
    """Base class for fincrypt errors."""


class PolicyError(FincryptError):
    """The policy file is invalid or doesn't match the data."""


class KeyNotFound(FincryptError):
    """No key for this subject, and no record that it was shredded (wrong keystore?)."""


class Shredded(FincryptError):
    """The subject's key was destroyed, so its data can no longer be decrypted."""


class IntegrityError(FincryptError):
    """A ciphertext failed authentication: it was altered, moved to another column, or uses another key."""
