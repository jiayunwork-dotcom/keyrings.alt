import base64
import getpass
import json
import multiprocessing
import os
import threading
from unittest import mock

import pytest

from keyrings.alt import file

MASTER = 'master-password'


def make_keyring(path, **kwargs):
    kr = file.EncryptedKeyring(**kwargs)
    kr.file_path = str(path)
    kr.keyring_key = MASTER
    return kr


@pytest.fixture
def keyring_path(tmp_path):
    return tmp_path / 'crypted_pass.cfg'


@pytest.fixture
def keyring(keyring_path):
    return make_keyring(keyring_path, revocation_tickets=True)


class TestDisabled:
    def test_disabled_by_default(self, keyring_path):
        assert make_keyring(keyring_path).revocation_tickets is False

    def test_issue_raises(self, keyring_path):
        kr = make_keyring(keyring_path)
        with pytest.raises(ValueError):
            kr.issue_revocation('svc', 'user', lambda pw: True)

    def test_apply_raises(self, keyring_path):
        kr = make_keyring(keyring_path)
        with pytest.raises(ValueError):
            kr.apply_revocation('ticket')

    def test_normal_ops_unchanged(self, keyring_path):
        kr = make_keyring(keyring_path)
        kr.set_password('svc', 'user', 'pw')
        assert kr.get_password('svc', 'user') == 'pw'
        kr.delete_password('svc', 'user')
        assert kr.get_password('svc', 'user') is None
        # no auxiliary lock file is created while disabled
        assert not os.path.exists(str(keyring_path) + '.revocation.lock')


class TestIssue:
    def test_non_callable_check(self, keyring):
        with pytest.raises(TypeError):
            keyring.issue_revocation('svc', 'user', 'not-callable')

    def test_missing_key_returns_none_and_skips_check(self, keyring):
        check = mock.Mock(return_value=True)
        assert keyring.issue_revocation('svc', 'user', check) is None
        check.assert_not_called()

    def test_missing_keyring_file(self, keyring, keyring_path):
        assert keyring.issue_revocation('svc', 'user', lambda pw: True) is None
        # the keyring file itself is not created as a side effect
        assert not keyring_path.exists()

    def test_check_receives_current_password_once(self, keyring):
        keyring.set_password('svc', 'user', 'pw-1')
        check = mock.Mock(return_value=False)
        keyring.issue_revocation('svc', 'user', check)
        check.assert_called_once_with('pw-1')

    def test_non_boolean_verdict(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        for verdict in ('yes', 1, None, object()):
            with pytest.raises(TypeError):
                keyring.issue_revocation('svc', 'user', lambda pw: verdict)

    def test_check_exception_propagates(self, keyring):
        keyring.set_password('svc', 'user', 'pw')

        def boom(pw):
            raise RuntimeError('boom')

        with pytest.raises(RuntimeError, match='boom'):
            keyring.issue_revocation('svc', 'user', boom)

    def test_false_verdict_issues_no_ticket(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        assert keyring.issue_revocation('svc', 'user', lambda pw: False) is None
        assert keyring.get_password('svc', 'user') == 'pw'

    def test_true_verdict_issues_ticket(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        assert isinstance(ticket, str)
        assert ticket
        # issuing a ticket does not modify the password
        assert keyring.get_password('svc', 'user') == 'pw'

    def test_check_may_inspect_password(self, keyring):
        keyring.set_password('svc', 'user', 'expected-pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: pw == 'expected-pw')
        assert ticket is not None
        assert keyring.issue_revocation('svc', 'user', lambda pw: pw == 'other') is None

    def test_ticket_carries_no_plaintext(self, keyring):
        keyring.set_password('svc', 'user', 'sup3r-secret')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        assert 'sup3r-secret' not in ticket
        payload = json.loads(base64.urlsafe_b64decode(ticket.split('.')[0]))
        assert payload['service'] == 'svc'
        assert payload['username'] == 'user'
        assert 'sup3r-secret' not in json.dumps(payload)

    def test_auxiliary_data_carries_no_plaintext(self, keyring):
        keyring.set_password('svc', 'user', 'sup3r-secret')
        keyring.issue_revocation('svc', 'user', lambda pw: True)
        with open(keyring.file_path, 'rb') as keyring_file:
            assert b'sup3r-secret' not in keyring_file.read()


class TestApply:
    def test_non_string_ticket(self, keyring):
        for bad in (None, 42, b'x.y', ['x', 'y']):
            with pytest.raises(ValueError):
                keyring.apply_revocation(bad)

    def test_malformed_ticket(self, keyring):
        for bad in ('', 'abc', '.', 'a.', '.b', 'a.b.c', '!!!.???'):
            with pytest.raises(ValueError):
                keyring.apply_revocation(bad)

    def test_tampered_ticket(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        body, sig = ticket.split('.')
        for altered in (
            body + '.' + ('A' if sig[0] != 'A' else 'B') + sig[1:],
            ('A' if body[0] != 'A' else 'B') + body[1:] + '.' + sig,
            body + '.',
            '.' + sig,
        ):
            with pytest.raises(ValueError):
                keyring.apply_revocation(altered)
        # failed attempts leave the key untouched
        assert keyring.get_password('svc', 'user') == 'pw'

    def test_ticket_from_other_keyring(self, keyring, tmp_path):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        # same master password, but a different keyring file
        other = make_keyring(tmp_path / 'other.cfg', revocation_tickets=True)
        other.set_password('svc', 'user', 'pw')
        with pytest.raises(ValueError):
            other.apply_revocation(ticket)

    def test_apply_before_any_issue(self, keyring, tmp_path):
        # this keyring has no revocation secret yet, so any ticket is foreign
        other = make_keyring(tmp_path / 'other.cfg', revocation_tickets=True)
        other.set_password('svc', 'user', 'pw')
        ticket = other.issue_revocation('svc', 'user', lambda pw: True)
        with pytest.raises(ValueError):
            keyring.apply_revocation(ticket)

    def test_apply_deletes_durably(self, keyring, keyring_path):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        assert keyring.apply_revocation(ticket) is True
        assert keyring.get_password('svc', 'user') is None
        # a fresh instance (as after a process restart) also sees it gone
        fresh = make_keyring(keyring_path, revocation_tickets=True)
        assert fresh.get_password('svc', 'user') is None

    def test_ticket_is_single_use(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        assert keyring.apply_revocation(ticket) is True
        assert keyring.apply_revocation(ticket) is False

    def test_apply_missing_key(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        keyring.delete_password('svc', 'user')
        assert keyring.apply_revocation(ticket) is False

    def test_rewrite_same_password_invalidates_ticket(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        # even writing the identical password counts as a new version
        keyring.set_password('svc', 'user', 'pw')
        assert keyring.apply_revocation(ticket) is False
        assert keyring.get_password('svc', 'user') == 'pw'

    def test_delete_and_recreate_invalidates_ticket(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        keyring.delete_password('svc', 'user')
        keyring.set_password('svc', 'user', 'pw')
        assert keyring.apply_revocation(ticket) is False

    def test_other_keys_do_not_affect_ticket(self, keyring):
        keyring.set_password('svc', 'user', 'pw')
        ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
        keyring.set_password('svc', 'other-user', 'other-pw')
        keyring.set_password('other-svc', 'user', 'other-pw')
        keyring.delete_password('svc', 'other-user')
        assert keyring.apply_revocation(ticket) is True
        assert keyring.get_password('svc', 'user') is None
        assert keyring.get_password('other-svc', 'user') == 'other-pw'

    def test_escaped_key_names(self, keyring):
        service = 'my service/%$'
        username = 'user@example.com'
        keyring.set_password(service, username, 'pw')
        ticket = keyring.issue_revocation(service, username, lambda pw: True)
        assert keyring.apply_revocation(ticket) is True
        assert keyring.get_password(service, username) is None


class TestConcurrency:
    def test_blocked_check_does_not_block_others(self, keyring, keyring_path):
        keyring.set_password('svc', 'user', 'pw-old')
        other = make_keyring(keyring_path, revocation_tickets=True)
        entered = threading.Event()
        release = threading.Event()
        seen = []

        def check(pw):
            seen.append(pw)
            entered.set()
            assert release.wait(30)
            return True

        result = []
        thread = threading.Thread(
            target=lambda: result.append(keyring.issue_revocation('svc', 'user', check))
        )
        thread.start()
        assert entered.wait(30)
        # other instances can still read, write, and delete the same key
        other.set_password('svc', 'user', 'pw-new')
        assert other.get_password('svc', 'user') == 'pw-new'
        release.set()
        thread.join(30)
        assert not thread.is_alive()
        (ticket,) = result
        assert seen == ['pw-old']
        # the ticket refers to the version check saw, which has changed since
        assert other.apply_revocation(ticket) is False
        assert other.get_password('svc', 'user') == 'pw-new'

    def test_delete_while_check_blocked(self, keyring, keyring_path):
        keyring.set_password('svc', 'user', 'pw')
        other = make_keyring(keyring_path, revocation_tickets=True)
        entered = threading.Event()
        release = threading.Event()

        def check(pw):
            entered.set()
            assert release.wait(30)
            return True

        result = []
        thread = threading.Thread(
            target=lambda: result.append(keyring.issue_revocation('svc', 'user', check))
        )
        thread.start()
        assert entered.wait(30)
        other.delete_password('svc', 'user')
        release.set()
        thread.join(30)
        assert not thread.is_alive()
        (ticket,) = result
        assert other.apply_revocation(ticket) is False


def _apply_worker(path, ticket, barrier, queue):
    kr = file.EncryptedKeyring(revocation_tickets=True)
    kr.file_path = path
    kr.keyring_key = MASTER
    barrier.wait(timeout=30)
    try:
        queue.put(kr.apply_revocation(ticket))
    except Exception as exc:  # pragma: no cover
        queue.put(exc)


def test_concurrent_apply_has_single_winner(keyring, keyring_path):
    keyring.set_password('svc', 'user', 'pw')
    ticket = keyring.issue_revocation('svc', 'user', lambda pw: True)
    ctx = multiprocessing.get_context('fork')
    barrier = ctx.Barrier(2)
    queue = ctx.Queue()
    procs = [
        ctx.Process(
            target=_apply_worker, args=(str(keyring_path), ticket, barrier, queue)
        )
        for _ in range(2)
    ]
    for proc in procs:
        proc.start()
    results = [queue.get(timeout=60) for _ in procs]
    for proc in procs:
        proc.join(60)
    assert all(isinstance(result, bool) for result in results)
    # at most one process may report a successful deletion
    assert sorted(results) == [False, True]
    # the deletion is durable across a fresh instance
    fresh = make_keyring(keyring_path, revocation_tickets=True)
    assert fresh.get_password('svc', 'user') is None


def test_enable_on_existing_keyring(keyring_path, monkeypatch):
    fake_getpass = mock.Mock(return_value=MASTER)
    monkeypatch.setattr(getpass, 'getpass', fake_getpass)
    # a keyring created before the option existed (tickets disabled)
    old = file.EncryptedKeyring()
    old.file_path = str(keyring_path)
    old.set_password('svc', 'user', 'pw')
    # enable tickets on the existing keyring without recreating it
    kr = file.EncryptedKeyring(revocation_tickets=True)
    kr.file_path = str(keyring_path)
    ticket = kr.issue_revocation('svc', 'user', lambda pw: pw == 'pw')
    assert ticket
    assert kr.apply_revocation(ticket) is True
    assert kr.get_password('svc', 'user') is None


def test_fresh_keyring_initialization(keyring_path, monkeypatch):
    # the first write to a brand-new enabled keyring initializes the file
    fake_getpass = mock.Mock(return_value=MASTER)
    monkeypatch.setattr(getpass, 'getpass', fake_getpass)
    kr = file.EncryptedKeyring(revocation_tickets=True)
    kr.file_path = str(keyring_path)
    kr.set_password('svc', 'user', 'pw')
    assert kr.get_password('svc', 'user') == 'pw'
    ticket = kr.issue_revocation('svc', 'user', lambda pw: True)
    assert kr.apply_revocation(ticket) is True
    assert kr.get_password('svc', 'user') is None


def test_unlocked_keyring_relocks(keyring_path, monkeypatch):
    # unlocking (e.g. after _lock()) works with the option enabled
    fake_getpass = mock.Mock(return_value=MASTER)
    monkeypatch.setattr(getpass, 'getpass', fake_getpass)
    kr = file.EncryptedKeyring(revocation_tickets=True)
    kr.file_path = str(keyring_path)
    kr.set_password('svc', 'user', 'pw')
    kr._lock()
    assert kr.get_password('svc', 'user') == 'pw'
    kr._lock()
    ticket = kr.issue_revocation('svc', 'user', lambda pw: True)
    assert ticket
    kr._lock()
    assert kr.apply_revocation(ticket) is True
