import base64
import configparser
import contextlib
import getpass
import hashlib
import hmac
import json
import os
import sys

from jaraco.classes import properties

from keyrings.alt.file_base import Keyring, decodebytes, encodebytes

from .escape import escape as escape_for_ini


class PlaintextKeyring(Keyring):
    """Simple File Keyring with no encryption"""

    priority = 0.5  # type: ignore
    "Applicable for all platforms, but not recommended"

    filename = 'keyring_pass.cfg'
    scheme = 'no encyption'
    version = '1.0'

    def encrypt(self, password, assoc=None):
        """Directly return the password itself, ignore associated data."""
        return password

    def decrypt(self, password_encrypted, assoc=None):
        """Directly return encrypted password, ignore associated data."""
        return password_encrypted


class Encrypted:
    """
    PyCryptodome-backed Encryption support
    """

    scheme = '[PBKDF2] AES256.CFB'
    version = '1.0'
    block_size = 32

    def __init__(self):
        vars(self).update(self._get_crypto_impl())

    @staticmethod
    def _get_crypto_impl():
        try:
            import Cryptodome.Random as Random  # noqa: F401
            from Cryptodome.Cipher import AES  # noqa: F401
            from Cryptodome.Protocol import KDF  # noqa: F401
        except ImportError:
            import Crypto.Random as Random  # noqa: F401
            from Crypto.Cipher import AES  # noqa: F401
            from Crypto.Protocol import KDF  # noqa: F401
        return locals()

    def _create_cipher(self, password, salt, IV):
        """
        Create the cipher object to encrypt or decrypt a payload.
        """
        pw = self.KDF.PBKDF2(password, salt, dkLen=self.block_size)
        return self.AES.new(pw[: self.block_size], self.AES.MODE_CFB, IV)

    def _get_new_password(self):
        while True:
            password = getpass.getpass("Please set a password for your new keyring: ")
            confirm = getpass.getpass('Please confirm the password: ')
            if password != confirm:  # pragma: no cover
                sys.stderr.write("Error: Your passwords didn't match\n")
                continue
            if '' == password.strip():  # pragma: no cover
                # forbid the blank password
                sys.stderr.write("Error: blank passwords aren't allowed.\n")
                continue
            return password


class EncryptedKeyring(Encrypted, Keyring):
    """PyCryptodome File Keyring"""

    filename = 'crypted_pass.cfg'
    pw_prefix = b'pw:'

    def __init__(self, revocation_tickets=False):
        """
        Create the keyring.

        When revocation_tickets is true, the keyring additionally supports
        issue_revocation and apply_revocation, which let one process flag
        a stored password for removal and another process remove exactly
        that version later. All processes sharing the same local keyring
        file should enable the option and use the same absolute file_path.
        """
        super().__init__()
        self.revocation_tickets = bool(revocation_tickets)

    @properties.classproperty
    def priority(cls):
        "Applicable for all platforms, but not recommended."
        try:
            cls._get_crypto_impl()
        except ImportError:  # pragma: no cover
            raise RuntimeError("pycryptodome/x required")
        if not json:  # pragma: no cover
            raise RuntimeError("JSON implementation such as simplejson required.")
        return 0.6

    @properties.NonDataProperty
    def keyring_key(self):
        # _unlock or _init_file will set the key or raise an exception
        if self._check_file():
            self._unlock()
        else:
            self._init_file()
        return self.keyring_key

    def _init_file(self):
        """
        Initialize a new password file and set the reference password.
        """
        self.keyring_key = self._get_new_password()
        # set a reference password, used to check that the password provided
        #  matches for subsequent checks.
        self.set_password(
            'keyring-setting', 'password reference', 'password reference value'
        )
        self._write_config_value('keyring-setting', 'scheme', self.scheme)
        self._write_config_value('keyring-setting', 'version', self.version)

    def _check_file(self):
        """
        Check if the file exists and has the expected password reference.
        """
        if not os.path.exists(self.file_path):
            return False
        self._migrate()
        config = configparser.RawConfigParser()
        config.read(self.file_path, encoding='utf-8')
        try:
            config.get(
                escape_for_ini('keyring-setting'), escape_for_ini('password reference')
            )
        except (configparser.NoSectionError, configparser.NoOptionError):
            return False
        try:
            self._check_scheme(config)
        except AttributeError:
            # accept a missing scheme
            return True
        return self._check_version(config)

    def _check_scheme(self, config):
        """
        check for a valid scheme

        raise ValueError otherwise
        raise AttributeError if missing
        """
        try:
            scheme = config.get(
                escape_for_ini('keyring-setting'), escape_for_ini('scheme')
            )
        except (configparser.NoSectionError, configparser.NoOptionError):
            raise AttributeError("Encryption scheme missing")

        # remove pointless crypto module name
        if scheme.startswith('PyCrypto '):
            scheme = scheme[9:]

        if scheme != self.scheme:
            raise ValueError(
                "Encryption scheme mismatch " f"(exp.: {self.scheme}, found: {scheme})"
            )

    def _check_version(self, config):
        """
        check for a valid version
        an existing scheme implies an existing version as well

        return True, if version is valid, and False otherwise
        """
        try:
            self.file_version = config.get(
                escape_for_ini('keyring-setting'), escape_for_ini('version')
            )
        except (configparser.NoSectionError, configparser.NoOptionError):
            return False
        return True

    def _unlock(self):
        """
        Unlock this keyring by getting the password for the keyring from the
        user.
        """
        self.keyring_key = getpass.getpass(
            'Please enter password for encrypted keyring: '
        )
        try:
            ref_pw = self.get_password('keyring-setting', 'password reference')
            assert ref_pw == 'password reference value'
        except AssertionError:
            self._lock()
            raise ValueError("Incorrect Password")

    def _lock(self):
        """
        Remove the keyring key from this instance.
        """
        del self.keyring_key

    def encrypt(self, password, assoc=None):
        # encrypt password, ignore associated data
        salt = self.Random.get_random_bytes(self.block_size)
        IV = self.Random.get_random_bytes(self.AES.block_size)
        cipher = self._create_cipher(self.keyring_key, salt, IV)
        password_encrypted = cipher.encrypt(self.pw_prefix + password)
        # Serialize the salt, IV, and encrypted password in a secure format
        data = dict(salt=salt, IV=IV, password_encrypted=password_encrypted)
        for key in data:
            # spare a few bytes: throw away newline from base64 encoding
            data[key] = encodebytes(data[key]).decode()[:-1]
        return json.dumps(data).encode()

    def decrypt(self, password_encrypted, assoc=None):
        # unpack the encrypted payload, ignore associated data
        data = json.loads(password_encrypted.decode())
        for key in data:
            data[key] = decodebytes(data[key].encode())
        cipher = self._create_cipher(self.keyring_key, data['salt'], data['IV'])
        plaintext = cipher.decrypt(data['password_encrypted'])
        assert plaintext.startswith(self.pw_prefix)
        return plaintext[3:]

    def get_password(self, service, username):
        if not self.revocation_tickets:
            return super().get_password(service, username)
        # Read under a shared lock so a concurrent apply_revocation appears
        # atomic; decrypt afterwards, as decryption may need to unlock the
        # keyring, which must not happen while the lock is held.
        blob = self._read_blob_locked(service, username)
        if blob is None:
            return None
        return self._decrypt_blob(service, username, blob)

    def set_password(self, service, username, password):
        if not self.revocation_tickets:
            return super().set_password(service, username, password)
        # Make sure the keyring key is available before taking the lock so
        # that no unlocking happens while the lock is held.
        self.keyring_key
        with self._file_lock(exclusive=True):
            return super().set_password(service, username, password)

    def delete_password(self, service, username):
        if not self.revocation_tickets:
            return super().delete_password(service, username)
        with self._file_lock(exclusive=True):
            return super().delete_password(service, username)

    @contextlib.contextmanager
    def _file_lock(self, exclusive):
        """
        Hold an advisory lock (fcntl.flock) shared by every process that
        uses this keyring file with revocation tickets enabled, so that a
        version check followed by a deletion is atomic with respect to
        ordinary reads, writes, and deletes. Only plain file operations
        may be performed while the lock is held; in particular the
        keyring key must already be available so that no unlocking (which
        itself reads the keyring) takes place here.
        """
        import fcntl

        lock_path = self.file_path + '.revocation.lock'
        storage_root = os.path.dirname(lock_path)
        if storage_root and not os.path.isdir(storage_root):  # pragma: no cover
            os.makedirs(storage_root, exist_ok=True)
        with open(lock_path, 'a+b') as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(lock_file, fcntl.LOCK_UN)

    def _load_config(self):
        config = configparser.RawConfigParser()
        if os.path.exists(self.file_path):
            config.read(self.file_path, encoding='utf-8')
        return config

    @staticmethod
    def _config_blob(config, service, username):
        """
        The raw stored (encrypted) value for the key, or None if absent.
        """
        try:
            value = config.get(escape_for_ini(service), escape_for_ini(username))
        except (configparser.NoOptionError, configparser.NoSectionError):
            return None
        return decodebytes(value.encode())

    def _read_blob(self, service, username):
        return self._config_blob(self._load_config(), service, username)

    def _read_blob_locked(self, service, username):
        with self._file_lock(exclusive=False):
            return self._read_blob(service, username)

    def _decrypt_blob(self, service, username, blob):
        assoc = self._generate_assoc(service, username)
        try:
            return self.decrypt(blob, assoc).decode('utf-8')
        except ValueError:
            return self.decrypt(blob).decode('utf-8')

    def _write_config_durable(self, config):
        """
        Write the config and flush it to stable storage, so that a
        completed revocation survives the process exiting.
        """
        with open(self.file_path, 'w', encoding='utf-8') as config_file:
            config.write(config_file)
            config_file.flush()
            os.fsync(config_file.fileno())

    @staticmethod
    def _version_of(blob):
        """
        Identify the version of a stored key.

        Every successful set_password stores a freshly encrypted blob
        (new salt and IV), so the digest of the stored bytes identifies
        exactly one version of the key, even when the same password was
        written again.
        """
        return hashlib.sha256(blob).hexdigest()

    _revocation_secret_option = 'revocation secret'

    def _secret_blob(self, config):
        try:
            value = config.get(
                escape_for_ini('keyring-setting'),
                escape_for_ini(self._revocation_secret_option),
            )
        except (configparser.NoOptionError, configparser.NoSectionError):
            return None
        return decodebytes(value.encode())

    def _get_revocation_secret(self):
        """
        The revocation secret of this keyring, or None if never created.

        The secret is a random value stored encrypted with the keyring
        key; neither it nor any password ever appears in the clear in the
        file or in a ticket.
        """
        with self._file_lock(exclusive=False):
            config = self._load_config()
        blob = self._secret_blob(config)
        return None if blob is None else self.decrypt(blob)

    def _ensure_revocation_secret(self):
        secret = self._get_revocation_secret()
        if secret is not None:
            return secret
        # The keyring key is needed to encrypt the new secret; make it
        # available before taking the exclusive lock.
        self.keyring_key
        with self._file_lock(exclusive=True):
            config = self._load_config()
            blob = self._secret_blob(config)
            if blob is not None:
                # Another process created the secret while we waited.
                return self.decrypt(blob)
            secret = self.Random.get_random_bytes(32)
            section = escape_for_ini('keyring-setting')
            if not config.has_section(section):
                config.add_section(section)
            config.set(
                section,
                escape_for_ini(self._revocation_secret_option),
                '\n' + encodebytes(self.encrypt(secret)).decode(),
            )
            self._write_config_durable(config)
            return secret

    @staticmethod
    def _ticket_key(secret):
        return hmac.new(
            secret, b'keyrings.alt.file revocation ticket', hashlib.sha256
        ).digest()

    def _make_ticket(self, service, username, version):
        secret = self._ensure_revocation_secret()
        payload = json.dumps(
            dict(v=1, service=service, username=username, version=version),
            sort_keys=True,
            separators=(',', ':'),
        ).encode('utf-8')
        body = base64.urlsafe_b64encode(payload).decode('ascii')
        signature = hmac.new(
            self._ticket_key(secret), body.encode('ascii'), hashlib.sha256
        ).digest()
        return body + '.' + base64.urlsafe_b64encode(signature).decode('ascii')

    def _parse_ticket(self, ticket):
        try:
            body, sep, sig_text = ticket.partition('.')
            if not sep or not body or '.' in sig_text:
                raise ValueError
            signature = base64.urlsafe_b64decode(sig_text.encode('ascii'))
            body_bytes = body.encode('ascii')
        except ValueError:
            raise ValueError('malformed revocation ticket') from None
        secret = self._get_revocation_secret()
        if secret is None:
            raise ValueError('revocation ticket was not issued by this keyring')
        expected = hmac.new(
            self._ticket_key(secret), body_bytes, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError(
                'revocation ticket was not issued by this keyring or was altered'
            )
        try:
            payload = json.loads(base64.urlsafe_b64decode(body_bytes))
        except ValueError:
            raise ValueError('malformed revocation ticket payload') from None
        if not isinstance(payload, dict) or payload.get('v') != 1:
            raise ValueError('malformed revocation ticket payload')
        service = payload.get('service')
        username = payload.get('username')
        version = payload.get('version')
        if not all(isinstance(field, str) for field in (service, username, version)):
            raise ValueError('malformed revocation ticket payload')
        return service, username, version

    def issue_revocation(self, service, username, check):
        """
        Verify the password stored for service and username and issue a
        revocation ticket for it.

        check is called once with the currently stored password and must
        return a boolean. If it returns True, a ticket (a non-empty
        string) is returned; another process may later pass it to
        apply_revocation to delete exactly the version of the key that
        check saw, even if the key has changed since. If the key does not
        exist or check returns False, no ticket is issued and None is
        returned. Issuing a ticket does not modify the keyring, and check
        is called without holding any lock, so other processes can keep
        reading, writing, and deleting the key while check runs.
        """
        if not self.revocation_tickets:
            raise ValueError(
                'revocation tickets are disabled; pass revocation_tickets=True '
                'to the keyring constructor to enable them'
            )
        if not callable(check):
            raise TypeError('check must be callable')
        blob = self._read_blob_locked(service, username)
        if blob is None:
            return None
        password = self._decrypt_blob(service, username, blob)
        version = self._version_of(blob)
        verdict = check(password)
        if not isinstance(verdict, bool):
            raise TypeError('check must return a boolean')
        if not verdict:
            return None
        return self._make_ticket(service, username, version)

    def apply_revocation(self, ticket):
        """
        Delete the key a revocation ticket refers to, provided the key is
        still exactly the version the ticket was issued for.

        Return True if the key was deleted and False if the key is gone,
        was overwritten (every successful set_password counts as a new
        version, even of the same password), or the ticket was already
        used. Raise ValueError if ticket is not a string, was altered, or
        was issued for a different keyring. The version check and the
        deletion are performed atomically with respect to ordinary reads,
        writes, and deletes, and the deletion is flushed to stable
        storage before returning.
        """
        if not self.revocation_tickets:
            raise ValueError(
                'revocation tickets are disabled; pass revocation_tickets=True '
                'to the keyring constructor to enable them'
            )
        if not isinstance(ticket, str):
            raise ValueError('revocation ticket must be a string')
        service, username, version = self._parse_ticket(ticket)
        with self._file_lock(exclusive=True):
            config = self._load_config()
            blob = self._config_blob(config, service, username)
            if blob is None:
                return False
            if self._version_of(blob) != version:
                return False
            config.remove_option(escape_for_ini(service), escape_for_ini(username))
            self._write_config_durable(config)
        return True

    def _migrate(self, keyring_password=None):
        """
        Convert older keyrings to the current format.
        """
