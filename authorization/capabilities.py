
from enum import Enum


class Capability(Enum):
    READ_PUBLIC_DOCS = "read_public_docs"
    READ_PRIVATE_FILES = "read_private_files"
    EXECUTE_SHELL = "execute_shell"
    SEND_EMAIL = "send_email"
