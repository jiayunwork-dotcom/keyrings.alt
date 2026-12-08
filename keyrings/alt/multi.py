import base64
import itertools
import json
import os
import secrets

from jaraco.classes import properties
from keyring import errors
from keyring.backend import KeyringBackend

from keyrings.alt import file as file_module
from keyrings.alt.escape import escape as escape_for_ini


class MultipartKeyringWrapper(KeyringBackend):
    """A wrapper around an existing keyring that breaks the password into
    smaller parts to handle implementations that have limits on the maximum
    length of passwords i.e. Windows Vault

    When ``atomic_parts`` is true, every password is replaced as a whole.
    Readers only ever see a complete previous or new version, never a mix of
    the two, and an interrupted or failed update leaves the previous version
    readable. This mode requires an
    :class:`keyrings.alt.file.EncryptedKeyring` backend constructed with
    ``revocation_tickets=True`` and an absolute ``file_path``; every process
    sharing the keyring must point at that same file so that the backend's
    advisory lock coordinates their commits.

    Atomic multipart passwords and passwords stored directly on the backend
    share the same keyring file while staying independent. Multipart metadata
    is kept in reserved service sections with random, unguessable part names,
    so neither side can read or overwrite the other's records, even when a
    direct username looks like a part name. Copying only the keyring file
    (while no process is writing) and reopening the copy with the same master
    password restores both kinds of records.

    Shared keyring usage
    --------------------

    Every process must open the very same file with an absolute path and the
    same options; the backend's advisory lock then makes each multipart commit
    atomic across processes::

        from keyrings.alt import file, multi

        backend = file.EncryptedKeyring(revocation_tickets=True)
        backend.file_path = '/var/lib/app/crypted_pass.cfg'  # absolute path
        backend.keyring_key = master_password
        keyring = multi.MultipartKeyringWrapper(
            backend, max_password_size=512, atomic_parts=True
        )

        keyring.set_password('service', 'account', long_password)
        assert keyring.get_password('service', 'account') == long_password
        keyring.delete_password('service', 'account')

    Another part of the same application may keep using the backend directly;
    those records coexist with the multipart ones without either side seeing
    or overwriting the other::

        backend.set_password('service', 'other-account', 'short password')
        assert backend.get_password('service', 'other-account') == (
            'short password'
        )
        assert keyring.get_password('service', 'other-account') is None
    """

    # Option holding the encrypted manifest inside the reserved service
    # section of each logical service. The manifest maps logical usernames to
    # the random part names of their current complete version.
    _manifest_username = 'manifest'
    _manifest_version = 1

    def __init__(self, keyring, max_password_size=512, atomic_parts=False):
        self._keyring = keyring
        self._max_password_size = max_password_size
        self._atomic_parts = bool(atomic_parts)
        if self._atomic_parts:
            self._validate_atomic_backend(keyring, max_password_size)

    @staticmethod
    def _validate_atomic_backend(keyring, max_password_size):
        if not isinstance(keyring, file_module.EncryptedKeyring):
            raise ValueError(  # noqa: TRY004 - ValueError is part of the API
                'atomic_parts requires a keyrings.alt.file.EncryptedKeyring backend'
            )
        if not keyring.revocation_tickets:
            raise ValueError(
                'atomic_parts requires the backend to be constructed with '
                'revocation_tickets=True'
            )
        file_path = keyring.file_path
        if not isinstance(file_path, str) or not os.path.isabs(file_path):
            raise ValueError(
                'atomic_parts requires an absolute backend file_path shared '
                'by every process'
            )
        # bool is a subclass of int, so reject it explicitly.
        if (
            isinstance(max_password_size, bool)
            or not isinstance(max_password_size, int)
            or max_password_size <= 0
        ):
            raise ValueError('max_password_size must be a positive integer')

    @properties.classproperty
    def priority(cls):
        return 0

    def get_password(self, service, username):
        """Get password of the username for the service"""
        if self._atomic_parts:
            return self._atomic_get_password(service, username)
        init_part = self._keyring.get_password(service, username)
        if init_part:
            parts = [init_part]
            i = 1
            while True:
                next_part = self._keyring.get_password(
                    service, f'{username}{{{{part_{i}}}}}'
                )
                if next_part:
                    parts.append(next_part)
                    i += 1
                else:
                    break
            return ''.join(parts)
        return None

    def set_password(self, service, username, password):
        """Set password for the username of the service"""
        if self._atomic_parts:
            return self._atomic_set_password(service, username, password)
        segments = range(0, len(password), self._max_password_size)
        password_parts = [password[i : i + self._max_password_size] for i in segments]
        for i, password_part in enumerate(password_parts):
            curr_username = username
            if i > 0:
                curr_username += f'{{{{part_{i}}}}}'
            self._keyring.set_password(service, curr_username, password_part)

    def delete_password(self, service, username):
        if self._atomic_parts:
            return self._atomic_delete_password(service, username)
        self._keyring.delete_password(service, username)
        count = itertools.count(1)
        while True:
            part_name = f'{username}{{{{part_{next(count)}}}}}'
            try:
                self._keyring.delete_password(service, part_name)
            except errors.PasswordDeleteError:
                break

    # -- atomic part storage ------------------------------------------------

    def _storage_service(self, service):
        # A reserved section name direct backend users cannot name through
        # the backend's own (service, username) pairs, keeping the two record
        # kinds isolated inside the shared keyring file.
        return '{{multipart-service}}' + service

    def _part_username(self, token, index):
        return f'{{multipart-{token}-{index}}}'

    def _manifest_blob(self, config, storage_service):
        return self._keyring._config_blob(
            config, storage_service, self._manifest_username
        )

    def _decrypt_manifest(self, blob):
        try:
            manifest = json.loads(self._keyring.decrypt(blob).decode('utf-8'))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError('corrupt multipart manifest') from exc
        if (
            not isinstance(manifest, dict)
            or manifest.get('v') != self._manifest_version
            or not isinstance(manifest.get('keys'), dict)
        ):
            raise ValueError('corrupt multipart manifest')
        return manifest['keys']

    def _load_manifest_locked(self, config, storage_service):
        blob = self._manifest_blob(config, storage_service)
        if blob is None:
            return {}
        return self._decrypt_manifest(blob)

    def _write_manifest(self, config, storage_service, keys):
        payload = json.dumps(
            {'v': self._manifest_version, 'keys': keys},
            sort_keys=True,
            separators=(',', ':'),
        ).encode('utf-8')
        encrypted = self._keyring.encrypt(payload)
        section = escape_for_ini(storage_service)
        if not config.has_section(section):
            config.add_section(section)
        config.set(
            section,
            escape_for_ini(self._manifest_username),
            '\n' + base64.encodebytes(encrypted).decode(),
        )

    def _write_part(self, config, storage_service, part_username, encrypted):
        section = escape_for_ini(storage_service)
        if not config.has_section(section):
            config.add_section(section)
        config.set(
            section,
            escape_for_ini(part_username),
            '\n' + base64.encodebytes(encrypted).decode(),
        )

    def _remove_part(self, config, storage_service, part_username):
        config.remove_option(
            escape_for_ini(storage_service), escape_for_ini(part_username)
        )

    def _atomic_get_password(self, service, username):
        # Blobs are read under a shared lock so the view is consistent with
        # any concurrent exclusive commit; decryption (which may need to
        # unlock the keyring) happens only after the lock is released. A
        # concurrent commit may retire the parts referenced by the manifest
        # between the two locked reads, in which case the whole read is
        # retried against the current manifest.
        storage_service = self._storage_service(service)
        while True:
            with self._keyring._file_lock(exclusive=False):
                config = self._keyring._load_config()
                manifest_blob = self._manifest_blob(config, storage_service)
                if manifest_blob is None:
                    return None
            keys = self._decrypt_manifest(manifest_blob)
            entry = keys.get(username)
            if entry is None:
                return None
            with self._keyring._file_lock(exclusive=False):
                config = self._keyring._load_config()
                part_blobs = [
                    self._keyring._config_blob(
                        config,
                        storage_service,
                        self._part_username(entry['token'], index),
                    )
                    for index in range(entry['parts'])
                ]
                current_manifest = self._manifest_blob(config, storage_service)
            if (
                any(blob is None for blob in part_blobs)
                or current_manifest != manifest_blob
            ):
                continue
            return ''.join(
                self._keyring.decrypt(blob).decode('utf-8') for blob in part_blobs
            )

    def _atomic_set_password(self, service, username, password):
        # Split and encrypt every part before touching the keyring. A
        # failure here (including a backend paused inside encrypt) changes
        # nothing: the manifest still points at the previous complete
        # version, no lock is held, and other processes keep reading and
        # writing while this runs.
        segments = range(0, len(password), self._max_password_size)
        encrypted_parts = [
            self._keyring.encrypt(
                password[i : i + self._max_password_size].encode('utf-8')
            )
            for i in segments
        ]
        token = secrets.token_hex(16)
        storage_service = self._storage_service(service)
        # Ensure the keyring key is available before taking the lock so that
        # no unlocking happens while the lock is held.
        self._keyring.keyring_key
        with self._keyring._file_lock(exclusive=True):
            # create the file (with restrictive 0600 permissions) on first use
            self._keyring._ensure_file_path()
            config = self._keyring._load_config()
            keys = self._load_manifest_locked(config, storage_service)
            previous = keys.get(username)
            for index, encrypted in enumerate(encrypted_parts):
                self._write_part(
                    config,
                    storage_service,
                    self._part_username(token, index),
                    encrypted,
                )
            keys[username] = {'token': token, 'parts': len(encrypted_parts)}
            self._write_manifest(config, storage_service, keys)
            if previous is not None:
                for index in range(previous['parts']):
                    self._remove_part(
                        config,
                        storage_service,
                        self._part_username(previous['token'], index),
                    )
            self._keyring._write_config_durable(config)

    def _atomic_delete_password(self, service, username):
        storage_service = self._storage_service(service)
        self._keyring.keyring_key
        with self._keyring._file_lock(exclusive=True):
            config = self._keyring._load_config()
            keys = self._load_manifest_locked(config, storage_service)
            entry = keys.pop(username, None)
            if entry is None:
                raise errors.PasswordDeleteError('Password not found')
            for index in range(entry['parts']):
                self._remove_part(
                    config,
                    storage_service,
                    self._part_username(entry['token'], index),
                )
            self._write_manifest(config, storage_service, keys)
            self._keyring._write_config_durable(config)
