import base64
import json
import multiprocessing
import os
import shutil
import sys
import threading

import pytest
from keyring.errors import PasswordDeleteError

from keyrings.alt import file, multi
from keyrings.alt.escape import escape as escape_for_ini
from keyrings.alt.escape import unescape as unescape_for_ini

MASTER = 'master-password'


def make_backend(path, **kwargs):
    backend = file.EncryptedKeyring(revocation_tickets=True, **kwargs)
    backend.file_path = str(path)
    backend.keyring_key = MASTER
    return backend


def make_wrapper(path, max_password_size=4, **kwargs):
    return multi.MultipartKeyringWrapper(
        make_backend(path),
        max_password_size=max_password_size,
        atomic_parts=True,
        **kwargs,
    )


@pytest.fixture
def keyring_path(tmp_path):
    return tmp_path / 'crypted_pass.cfg'


@pytest.fixture
def wrapper(keyring_path):
    return make_wrapper(keyring_path)


class TestConstruction:
    def test_disabled_by_default_keeps_legacy_behavior(self, keyring_path):
        backend = make_backend(keyring_path)
        kr = multi.MultipartKeyringWrapper(backend, max_password_size=2)
        assert kr._atomic_parts is False
        kr.set_password('svc', 'user', 'abcd')
        # legacy layout: directly readable part keys on the backend
        assert backend.get_password('svc', 'user') == 'ab'
        assert backend.get_password('svc', 'user{{part_1}}') == 'cd'

    @pytest.mark.parametrize('bad_size', [0, -1, 1.5, '4', None, True, False])
    def test_bad_max_password_size(self, keyring_path, bad_size):
        with pytest.raises(ValueError):
            multi.MultipartKeyringWrapper(
                make_backend(keyring_path),
                max_password_size=bad_size,
                atomic_parts=True,
            )

    def test_rejects_non_encrypted_backend(self, keyring_path):
        plain = file.PlaintextKeyring()
        plain.file_path = str(keyring_path)
        with pytest.raises(ValueError):
            multi.MultipartKeyringWrapper(plain, atomic_parts=True)

    def test_rejects_backend_without_revocation_tickets(self, keyring_path):
        backend = file.EncryptedKeyring()
        backend.file_path = str(keyring_path)
        assert backend.revocation_tickets is False
        with pytest.raises(ValueError):
            multi.MultipartKeyringWrapper(backend, atomic_parts=True)

    def test_rejects_relative_file_path(self, tmp_path):
        backend = file.EncryptedKeyring(revocation_tickets=True)
        backend.file_path = os.path.join('relative', 'crypted.cfg')
        with pytest.raises(ValueError):
            multi.MultipartKeyringWrapper(backend, atomic_parts=True)

    def test_accepts_absolute_file_path(self, keyring_path):
        backend = make_backend(keyring_path)
        kr = multi.MultipartKeyringWrapper(backend, atomic_parts=True)
        assert kr._atomic_parts is True
        assert os.path.isabs(backend.file_path)


class TestRoundTrip:
    def test_long_password_is_split_and_joined(self, keyring_path, wrapper):
        value = '0123456789'
        wrapper.set_password('svc', 'user', value)
        assert wrapper.get_password('svc', 'user') == value
        # the value really lives in several encrypted parts, never in the
        # clear under the logical (service, username) pair
        backend = wrapper._keyring
        assert backend.get_password('svc', 'user') is None
        storage = wrapper._storage_service('svc')
        config = backend._load_config()
        escaped_storage = escape_for_ini(storage)
        assert config.has_section(escaped_storage)
        option_names = [
            unescape_for_ini(option) for option in config.options(escaped_storage)
        ]
        assert any('multipart-' in option for option in option_names)
        assert len(option_names) >= 2  # manifest plus at least one part

    def test_short_password_single_part(self, wrapper):
        wrapper.set_password('svc', 'user', 'abc')
        assert wrapper.get_password('svc', 'user') == 'abc'

    def test_empty_password_round_trips(self, wrapper):
        wrapper.set_password('svc', 'empty', '')
        assert wrapper.get_password('svc', 'empty') == ''

    def test_missing_key_reads_none(self, wrapper):
        assert wrapper.get_password('svc', 'nope') is None

    def test_missing_key_delete_raises(self, wrapper):
        with pytest.raises(PasswordDeleteError):
            wrapper.delete_password('svc', 'nope')

    def test_delete_removes_the_whole_password(self, keyring_path, wrapper):
        wrapper.set_password('svc', 'user', '0123456789')
        wrapper.delete_password('svc', 'user')
        assert wrapper.get_password('svc', 'user') is None
        # no parts remain in the file
        backend = wrapper._keyring
        config = backend._load_config()
        storage = escape_for_ini(wrapper._storage_service('svc'))
        option_names = (
            [unescape_for_ini(option) for option in config.options(storage)]
            if config.has_section(storage)
            else []
        )
        assert all('multipart-' not in option for option in option_names)
        with pytest.raises(PasswordDeleteError):
            wrapper.delete_password('svc', 'user')

    def test_overwrite_long_with_short_drops_old_tail(self, wrapper):
        wrapper.set_password('svc', 'user', '0123456789')
        wrapper.set_password('svc', 'user', 'ab')
        assert wrapper.get_password('svc', 'user') == 'ab'

    def test_overwrite_short_with_long(self, wrapper):
        wrapper.set_password('svc', 'user', 'ab')
        wrapper.set_password('svc', 'user', '0123456789')
        assert wrapper.get_password('svc', 'user') == '0123456789'

    def test_same_length_overwrite(self, wrapper):
        wrapper.set_password('svc', 'user', 'abcd')
        wrapper.set_password('svc', 'user', 'wxyz')
        assert wrapper.get_password('svc', 'user') == 'wxyz'

    def test_many_keys_and_services_are_independent(self, wrapper):
        for service in ('a', 'b'):
            for user in ('u1', 'u2'):
                wrapper.set_password(service, user, service + user * 5)
        for service in ('a', 'b'):
            for user in ('u1', 'u2'):
                assert wrapper.get_password(service, user) == service + user * 5

    def test_unicode_password(self, wrapper):
        value = '口令☃' * 10
        wrapper.set_password('svc', '用户', value)
        assert wrapper.get_password('svc', '用户') == value

    def test_parts_are_encrypted_by_backend(self, keyring_path, wrapper):
        wrapper.set_password('svc', 'user', '0123456789')
        with open(keyring_path, 'rb') as keyring_file:
            raw = keyring_file.read()
        assert b'0123456789' not in raw
        # the manifest is encrypted, so the logical username is not exposed
        assert b'user' not in raw

    def test_auxiliary_lock_file_has_no_contents(self, keyring_path, wrapper):
        wrapper.set_password('svc', 'user', 'pw')
        lock_path = str(keyring_path) + '.revocation.lock'
        assert os.path.exists(lock_path)
        assert os.path.getsize(lock_path) == 0

    @pytest.mark.skipif(
        sys.platform == 'win32',
        reason="Group/World permissions aren't meaningful on Windows",
    )
    def test_keyring_file_is_not_world_accessible(self, keyring_path, wrapper):
        wrapper.set_password('svc', 'user', 'pw')
        assert os.path.exists(keyring_path)
        assert os.stat(keyring_path).st_mode & 0o077 == 0


class TestSharedKeyring:
    def test_direct_and_multipart_records_are_mutually_invisible(self, keyring_path):
        backend = make_backend(keyring_path)
        wrapper = multi.MultipartKeyringWrapper(
            backend, max_password_size=4, atomic_parts=True
        )
        wrapper.set_password('svc', 'user', 'multipart-secret')
        backend.set_password('svc', 'user', 'direct-secret')

        # each side sees only its own record
        assert wrapper.get_password('svc', 'user') == 'multipart-secret'
        assert backend.get_password('svc', 'user') == 'direct-secret'

        # usernames shaped like internal names do not collide
        for lookalike in (
            'user{{part_1}}',
            'user{{multipart}}',
            '{{multipart}}',
        ):
            backend.set_password('svc', lookalike, 'lookalike-pw')
            assert backend.get_password('svc', lookalike) == 'lookalike-pw'
        assert wrapper.get_password('svc', 'user') == 'multipart-secret'

        # deletes on one side leave the other intact
        wrapper.delete_password('svc', 'user')
        assert wrapper.get_password('svc', 'user') is None
        assert backend.get_password('svc', 'user') == 'direct-secret'
        backend.delete_password('svc', 'user')
        assert backend.get_password('svc', 'user') is None

    def test_direct_writes_preserved_across_multipart_commit(self, keyring_path):
        backend = make_backend(keyring_path)
        wrapper = multi.MultipartKeyringWrapper(
            backend, max_password_size=4, atomic_parts=True
        )
        backend.set_password('svc', 'direct', 'd1')
        wrapper.set_password('svc', 'multi', 'm' * 20)
        wrapper.set_password('svc', 'multi', 'n' * 5)
        wrapper.delete_password('svc', 'multi')
        assert backend.get_password('svc', 'direct') == 'd1'

    def test_multipart_commits_preserved_across_direct_writes(self, keyring_path):
        backend = make_backend(keyring_path)
        wrapper = multi.MultipartKeyringWrapper(
            backend, max_password_size=4, atomic_parts=True
        )
        wrapper.set_password('svc', 'multi', 'm' * 20)
        backend.set_password('svc', 'direct', 'd1')
        backend.set_password('svc', 'direct', 'd2')
        backend.delete_password('svc', 'direct')
        assert wrapper.get_password('svc', 'multi') == 'm' * 20

    def test_copy_only_the_keyring_file_and_reopen(self, keyring_path, tmp_path):
        backend = make_backend(keyring_path)
        wrapper = multi.MultipartKeyringWrapper(
            backend, max_password_size=4, atomic_parts=True
        )
        wrapper.set_password('svc', 'multi', 'multipart-secret')
        backend.set_password('svc', 'direct', 'direct-secret')

        copy_path = tmp_path / 'copy.cfg'
        shutil.copy(keyring_path, copy_path)
        copy_backend = make_backend(copy_path)
        copy_wrapper = multi.MultipartKeyringWrapper(
            copy_backend, max_password_size=4, atomic_parts=True
        )
        assert copy_wrapper.get_password('svc', 'multi') == 'multipart-secret'
        assert copy_backend.get_password('svc', 'direct') == 'direct-secret'

    def test_corrupt_manifest_raises_value_error(self, keyring_path, wrapper):
        wrapper.set_password('svc', 'user', 'pw')
        backend = wrapper._keyring
        # overwrite the encrypted manifest with an invalid payload
        backend.set_password(
            wrapper._storage_service('svc'),
            wrapper._manifest_username,
            'not-a-manifest',
        )
        with pytest.raises(ValueError, match='corrupt multipart manifest'):
            wrapper.get_password('svc', 'user')

    def test_unsupported_manifest_version_raises(self, keyring_path, wrapper):
        wrapper.set_password('svc', 'user', 'pw')
        backend = wrapper._keyring
        payload = json.dumps({'v': 99, 'keys': {}}).encode('utf-8')
        section = escape_for_ini(wrapper._storage_service('svc'))
        config = backend._load_config()
        config.set(
            section,
            escape_for_ini(wrapper._manifest_username),
            '\n' + base64.encodebytes(backend.encrypt(payload)).decode(),
        )
        backend._write_config_durable(config)
        with pytest.raises(ValueError, match='corrupt multipart manifest'):
            wrapper.get_password('svc', 'user')


class PausingEncryptedKeyring(file.EncryptedKeyring):
    """
    Backend whose encrypt blocks on the second part of the write carrying
    ``target_password`` until an event is set, counting every encrypt call
    and optionally failing the paused one.
    """

    def __init__(
        self, pause_event=None, release_event=None, fail=False, target_password=None
    ):
        super().__init__(revocation_tickets=True)
        self.pause_event = pause_event
        self.release_event = release_event
        self.fail = fail
        self.target_password = target_password
        self.encrypt_calls = 0
        self._target_part = 0

    def encrypt(self, password, assoc=None):
        self.encrypt_calls += 1
        if self.target_password is not None:
            # the first part of the target write marks its beginning; the
            # following encrypt call is that write's second part
            if password == self.target_password[:4].encode('utf-8'):
                self._target_part = 1
            elif self._target_part == 1:
                self._target_part = 2
                self.pause_event.set()
                if self.release_event is not None:
                    self.release_event.wait(30)
                if self.fail:
                    raise RuntimeError('encrypt failed on second part')
        return super().encrypt(password, assoc)


class TestAtomicUpdate:
    def test_paused_encrypt_leaves_old_version_readable(self, keyring_path):
        pause = threading.Event()
        release = threading.Event()
        backend = PausingEncryptedKeyring(
            pause, release, target_password='new-value-111'
        )
        backend.file_path = str(keyring_path)
        backend.keyring_key = MASTER
        writer = multi.MultipartKeyringWrapper(
            backend, max_password_size=4, atomic_parts=True
        )
        writer.set_password('svc', 'user', 'old-value-000')

        other = make_wrapper(keyring_path)
        errors = []

        def blocked_write():
            try:
                writer.set_password('svc', 'user', 'new-value-111')
            except Exception as exc:  # pragma: no cover - reported below # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=blocked_write)
        thread.start()
        assert pause.wait(30)

        # while the writer is encrypting its second part, other instances
        # still read the old value and can write other keys
        assert other.get_password('svc', 'user') == 'old-value-000'
        other.set_password('svc', 'other', 'other-pw')
        assert other.get_password('svc', 'other') == 'other-pw'
        backend.set_password('svc', 'direct', 'direct-pw')

        release.set()
        thread.join(30)
        assert not thread.is_alive()
        assert errors == []
        assert other.get_password('svc', 'user') == 'new-value-111'
        assert other.get_password('svc', 'other') == 'other-pw'
        assert backend.get_password('svc', 'direct') == 'direct-pw'

    def test_encrypt_error_propagates_and_keeps_old_value(self, keyring_path):
        pause = threading.Event()
        release = threading.Event()
        backend = PausingEncryptedKeyring(
            pause, release, fail=True, target_password='new-value-111'
        )
        backend.file_path = str(keyring_path)
        backend.keyring_key = MASTER
        writer = multi.MultipartKeyringWrapper(
            backend, max_password_size=4, atomic_parts=True
        )
        writer.set_password('svc', 'user', 'old-value-000')
        with pytest.raises(RuntimeError, match='second part'):
            writer.set_password('svc', 'user', 'new-value-111')
        assert writer.get_password('svc', 'user') == 'old-value-000'
        # a fresh instance sees the unchanged value too
        assert make_wrapper(keyring_path).get_password('svc', 'user') == (
            'old-value-000'
        )

    def test_encrypt_error_on_brand_new_key_leaves_it_absent(self, keyring_path):
        pause = threading.Event()
        backend = PausingEncryptedKeyring(
            pause, fail=True, target_password='brand-new-value'
        )
        backend.file_path = str(keyring_path)
        backend.keyring_key = MASTER
        writer = multi.MultipartKeyringWrapper(
            backend, max_password_size=4, atomic_parts=True
        )
        with pytest.raises(RuntimeError, match='second part'):
            writer.set_password('svc', 'user', 'brand-new-value')
        assert writer.get_password('svc', 'user') is None
        assert make_wrapper(keyring_path).get_password('svc', 'user') is None


def _pause_worker(path, ready, release, queue):
    try:
        backend = PausingEncryptedKeyring(
            ready, release, target_password='new-value-111'
        )
        backend.file_path = path
        backend.keyring_key = MASTER
        wrapper = multi.MultipartKeyringWrapper(
            backend, max_password_size=4, atomic_parts=True
        )
        wrapper.set_password('svc', 'user', 'new-value-111')
        queue.put('done')
    except Exception as exc:  # pragma: no cover - reported back # noqa: BLE001
        queue.put(repr(exc))


class TestProcessBoundary:
    def test_killed_writer_at_pause_leaves_old_version(self, keyring_path):
        wrapper = make_wrapper(keyring_path)
        wrapper.set_password('svc', 'user', 'old-value-000')

        ctx = multiprocessing.get_context('fork')
        ready = ctx.Event()
        release = ctx.Event()
        queue = ctx.Queue()
        proc = ctx.Process(
            target=_pause_worker,
            args=(str(keyring_path), ready, release, queue),
        )
        proc.start()
        assert ready.wait(30)
        proc.terminate()
        proc.join(30)
        assert not proc.is_alive()

        # reopening the keyring still yields the previous complete version
        fresh = make_wrapper(keyring_path)
        assert fresh.get_password('svc', 'user') == 'old-value-000'

    def test_killed_writer_at_pause_when_key_was_absent(self, keyring_path):
        ctx = multiprocessing.get_context('fork')
        ready = ctx.Event()
        release = ctx.Event()
        queue = ctx.Queue()
        proc = ctx.Process(
            target=_pause_worker,
            args=(str(keyring_path), ready, release, queue),
        )
        proc.start()
        assert ready.wait(30)
        proc.terminate()
        proc.join(30)
        assert not proc.is_alive()

        assert make_wrapper(keyring_path).get_password('svc', 'user') is None

    def test_committed_writes_and_deletes_survive_reopen(self, keyring_path):
        wrapper = make_wrapper(keyring_path)
        wrapper.set_password('svc', 'kept', 'keep-me')
        wrapper.set_password('svc', 'gone', 'delete-me')
        wrapper.delete_password('svc', 'gone')

        fresh = make_wrapper(keyring_path)
        assert fresh.get_password('svc', 'kept') == 'keep-me'
        assert fresh.get_password('svc', 'gone') is None


class TestConcurrency:
    def test_concurrent_overwrites_are_linearizable(self, keyring_path):
        wrapper = make_wrapper(keyring_path)
        value_a = 'A' * 40
        value_b = 'B' * 7
        wrapper.set_password('svc', 'user', value_a)
        stop = threading.Event()
        seen = []

        def reader():
            while not stop.is_set():
                value = wrapper.get_password('svc', 'user')
                assert value in (value_a, value_b)
                # no mixed-length tail from a retired version
                assert value is None or set(value) <= {value[0]}
                seen.append(value)

        readers = [threading.Thread(target=reader) for _ in range(4)]
        for thread in readers:
            thread.start()

        writer = threading.Thread(
            target=lambda: [
                wrapper.set_password('svc', 'user', value_b if i % 2 else value_a)
                for i in range(20)
                if not stop.is_set()
            ]
        )
        writer.start()
        writer.join(60)
        stop.set()
        for thread in readers:
            thread.join(30)
            assert not thread.is_alive()
        assert seen
        final = wrapper.get_password('svc', 'user')
        assert final in (value_a, value_b)

    def test_concurrent_disjoint_keys_keep_every_commit(self, keyring_path):
        wrapper = make_wrapper(keyring_path)
        errors = []

        def worker(prefix):
            try:
                for i in range(10):
                    user = f'{prefix}-{i}'
                    wrapper.set_password('svc', user, f'pw-{prefix}-{i}')
            except Exception as exc:  # pragma: no cover # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(p,)) for p in 'xy']
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
            assert not thread.is_alive()
        assert errors == []
        for prefix in 'xy':
            for i in range(10):
                assert wrapper.get_password('svc', f'{prefix}-{i}') == (
                    f'pw-{prefix}-{i}'
                )

    def test_delete_concurrent_with_reads(self, keyring_path):
        wrapper = make_wrapper(keyring_path)
        wrapper.set_password('svc', 'user', 'x' * 40)
        stop = threading.Event()
        values = []

        def reader():
            while not stop.is_set():
                values.append(wrapper.get_password('svc', 'user'))

        thread = threading.Thread(target=reader)
        thread.start()
        wrapper.delete_password('svc', 'user')
        stop.set()
        thread.join(30)
        assert values[-1] is None
        assert all(value is None or value == 'x' * 40 for value in values)
