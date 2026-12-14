"""Session and password helpers."""
import hashlib
import pickle
import yaml


def load_session(blob):
    return pickle.loads(blob)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def load_settings(text):
    # safe: safe_load, must not be reported
    return yaml.safe_load(text)


def checksum(data):
    # safe: sha256 integrity check
    return hashlib.sha256(data).hexdigest()
